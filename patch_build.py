BOOTSTRAP_C = r'''#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLKROSET   0x125d
#define KSUD_STAGE "/data/user_de/0/df.root/ksud"
#define KSUD       "/data/adb/ksud"
#define PREFS_PATH "/data/user_de/0/df.root/shared_prefs/dfroot.xml"
#define MODULES_DIR "/data/adb/modules"

static int pref_true(const char *buf, const char *key)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "name=\"%s\"", key);
    char *p = strstr(buf, needle);
    if (!p) return 0;
    char *tag_end = strchr(p, '>');
    char *v = strstr(p, "value=\"true\"");
    return v && tag_end && v < tag_end;
}

static int read_prefs(char *su_manager, size_t su_manager_size, int *soft_reboot,
                      int *disable_modules)
{
    int fd = open(PREFS_PATH, O_RDONLY);
    if (fd < 0) return -1;

    char buf[4096];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *p = strstr(buf, "name=\"su_manager\">");
    if (!p) return -1;
    p += strlen("name=\"su_manager\">");
    char *end = strchr(p, '<');
    if (!end) return -1;
    size_t len = end - p;
    if (len == 0 || len >= su_manager_size) return -1;
    memcpy(su_manager, p, len);
    su_manager[len] = '\0';

    *soft_reboot = pref_true(buf, "soft_reboot");
    *disable_modules = pref_true(buf, "disable_modules");

    return 0;
}

static int adopt_zygote_env(void)
{
    FILE *f = popen("pidof zygote64 zygote", "r");
    if (!f) return -1;
    int pid = 0;
    fscanf(f, "%d", &pid);
    pclose(f);
    if (!pid) return -1;

    char path[32];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static char buf[16384];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    for (char *p = buf, *end = buf + n; p < end; p += strlen(p) + 1)
        putenv(p);
    return 0;
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1;
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static int set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
            int on = 1;
            ioctl(fd, BLKROSET, &on);
        }
        close(fd);
    }

    closedir(dir);
    return 0;
}

static int late_load_running(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    char path[64], buf[256];
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        char *end;
        strtol(e->d_name, &end, 10);
        if (*end) continue;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        for (int i = 0; i < n; i++)
            if (!buf[i]) buf[i] = ' ';
        if (strstr(buf, "ksud") && strstr(buf, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int run_ctx(const char *ctx, char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd >= 0) { write(fd, ctx, strlen(ctx)); close(fd); }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void touch(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0666);
    if (fd >= 0)
        close(fd);
}

/* Mark every installed module disabled before ksud runs. A broken module
 * otherwise loads on the next boot and bootloops the device. */
static int disable_modules(void)
{
    DIR *dir = opendir(MODULES_DIR);
    if (!dir) {
        /* A manager that has never had a module installed has no MODULES_DIR at all, and this step
         * exists only so that no module is left enabled - which an absent directory already
         * satisfies. Returning -1 here used to cost the entire root: main() touches dfme1 and exits
         * before ksud is ever started, so a user who switched the Modules card off on such a device
         * could not get root at all, and KernelSU with no modules installed is the ordinary state of
         * an untouched install. Anything other than ENOENT - permission, I/O - is a real failure and
         * still aborts. Nothing is logged: bootstrap has no stdout channel, its only voice is the
         * dfm and dfme nodes exp.c polls, and "there was nothing to disable" has nothing to say. */
        if (errno == ENOENT)
            return 0;
        return -1;
    }

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (ent->d_name[0] == '.')
            continue;
        char path[256];
        snprintf(path, sizeof(path), MODULES_DIR "/%s/disable", ent->d_name);
        touch(path);
    }
    closedir(dir);
    return 0;
}

/* KernelSU kernel module for this device's kernel, embedded at build time by the
 * CI patch. On non-GKI kernels (5.4 here) the manager's own LKM does not fit,
 * so the bootstrap - already running as root in the init domain once dfroot.ko
 * hooked in - loads ours before ksud's late-load runs. */
asm(".section .rodata\n"
    ".global ksu_ko_start\n.global ksu_ko_end\n"
    "ksu_ko_start:\n.incbin \"ko/kernelsu-5.4.210-vivo.ko\"\nksu_ko_end:\n");
extern char ksu_ko_start[], ksu_ko_end[];

static int write_file(const char *path, const char *data, int len)
{
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int w = 0;
    while (w < len) {
        int r = (int)write(fd, data + w, len - w);
        if (r <= 0) { close(fd); return -1; }
        w += r;
    }
    close(fd);
    chmod(path, 0644);
    return 0;
}

static int load_kernelsu(void)
{
    int len = (int)(ksu_ko_end - ksu_ko_start);
    if (len <= 0) return -1;
    if (write_file("/data/local/tmp/kernelsu.ko", ksu_ko_start, len))
        return -1;
    static const char *const insmods[] = {
        "/system/bin/insmod",
        "/vendor/bin/insmod",
        "/system/bin/toybox",
    };
    for (size_t i = 0; i < sizeof(insmods) / sizeof(insmods[0]); i++) {
        int rc = run_ctx(NULL, (char *[]){ (char *)insmods[i],
                                            "/data/local/tmp/kernelsu.ko", NULL });
        if (rc == 0) return 0;
    }
    return -1;
}

int main(void)
{
    touch("/dev/dfm1");
    char su_manager[256];
    int soft_reboot, disable_mods;
    if (read_prefs(su_manager, sizeof(su_manager), &soft_reboot, &disable_mods) != 0) {
        touch("/dev/dfme0");
        return 1;
    }

    touch("/dev/dfm2");
    if (adopt_zygote_env())
        touch("/dev/dfmw0");

    touch("/dev/dfm3");
    if (set_partitions_ro())
        touch("/dev/dfmw1");

    /* 在 ksud late-load 之前先把本机内核的 kernelsu.ko 挂上：
     * 非 GKI 内核上管理器自带的 LKM 不适用，这里挂的是为 5.4.210 编的那份。 */
    load_kernelsu();

    if (disable_mods) {
        touch("/dev/dfm4");
        if (disable_modules()) {
            touch("/dev/dfme1");
            return 1;
        }
    }

    touch("/dev/dfm5");    
    if (run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load", "--package-name", su_manager, NULL }) == 0) {
        touch("/dev/dfm6");
        if (soft_reboot) {
            while (late_load_running()) sleep(1);
            run_ctx("u:r:ksu:s0", (char *[]){ KSUD, "soft-reboot", NULL });
        }
    } else {
        touch("/dev/dfme2");
    }
        
    return 0;
}
'''


import base64, gzip, os, pathlib, subprocess, sys

root = pathlib.Path('.')
src = root / 'src'
assert (src / 'app/src/main/jni/exp.c').exists(), 'upstream missing: run git clone first'

jni = src / 'app/src/main/jni'
ko = jni / 'ko'
ko.mkdir(parents=True, exist_ok=True)

# 1) 两个 ko
(ko / 'dfroot-android11-5.4.ko').write_bytes(gzip.decompress(base64.b64decode((root / 'dfroot-ko.b64').read_text().strip())))
(ko / 'kernelsu-5.4.210-vivo.ko').write_bytes(gzip.decompress(base64.b64decode((root / 'ksu-ko.b64').read_text().strip())))

# 2) 其它 GKI 槽位用同一份占位（运行时不会命中）
for f in ('android12-5.10', 'android13-5.10', 'android13-5.15', 'android14-5.15',
          'android14-6.1', 'android15-6.6', 'android16-6.12', 'android17-6.18'):
    (ko / f'dfroot-{f}.ko').write_bytes((ko / 'dfroot-android11-5.4.ko').read_bytes())

# 3) 模块表加一行 {11,5,4}
p = jni / 'ko_select.h'
s = p.read_text()
s = s.replace('extern char dfroot_ko_17_6_18_start[], dfroot_ko_17_6_18_end[];',
              'extern char dfroot_ko_17_6_18_start[], dfroot_ko_17_6_18_end[];\n'
              'extern char dfroot_ko_11_5_4_start[],  dfroot_ko_11_5_4_end[];')
s = s.replace('    {12,  5, 10, dfroot_ko_12_5_10_start,  dfroot_ko_12_5_10_end},',
              '    {11,  5,  4, dfroot_ko_11_5_4_start,   dfroot_ko_11_5_4_end},\n'
              '    {12,  5, 10, dfroot_ko_12_5_10_start,  dfroot_ko_12_5_10_end},')
p.write_text(s)

# 4) exp.c 内嵌新 ko
p = jni / 'exp.c'
s = p.read_text()
anchor = ('    ".global dfroot_ko_17_6_18_start\\n.global dfroot_ko_17_6_18_end\\n"\n'
          '    "dfroot_ko_17_6_18_start:\\n.incbin \\"ko/dfroot-android17-6.18.ko\\"\\n'
          'dfroot_ko_17_6_18_end:\\n"')
assert anchor in s, 'exp.c anchor not found'
add = ('\n    ".global dfroot_ko_11_5_4_start\\n.global dfroot_ko_11_5_4_end\\n"\n'
       '    "dfroot_ko_11_5_4_start:\\n.incbin \\"ko/dfroot-android11-5.4.ko\\"\\n'
       'dfroot_ko_11_5_4_end:\\n"')
p.write_text(s.replace(anchor, anchor + add))

# 5) CMake
p = jni / 'CMakeLists.txt'
s = p.read_text()
s = s.replace('set(KO_FILES\n', 'set(KO_FILES\n    "${JNI_DIR}/ko/dfroot-android11-5.4.ko"\n')
p.write_text(s)

# 6) gradle：NDK 版本，必要时 37 -> 36
p = src / 'app/build.gradle.kts'
s = p.read_text()
if os.environ.get('SDK_FALLBACK') == '1':
    s = s.replace('compileSdk = 37', 'compileSdk = 36').replace('targetSdk = 37', 'targetSdk = 36')
if 'ndkVersion' not in s:
    s = s.replace('compileSdk = ', 'ndkVersion = "27.2.12479018"\n    compileSdk = ', 1)
p.write_text(s)

# 7) bootstrap.c：内嵌 kernelsu.ko，root 后 insmod
(jni / 'bootstrap.c').write_text(BOOTSTRAP_C)

print('patched ok; ko sizes:',
      (ko / 'dfroot-android11-5.4.ko').stat().st_size,
      (ko / 'kernelsu-5.4.210-vivo.ko').stat().st_size)
