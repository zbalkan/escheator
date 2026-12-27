/* Offline inspection of a verified upstream classmap.h, not a live kernel. */
#include <stdio.h>
struct security_class_mapping {
    const char *name;
    const char *perms[33];
};
#include "classmap.h"

int main(void)
{
    for (unsigned c = 0; secclass_map[c].name; ++c) {
        const struct security_class_mapping *entry = &secclass_map[c];
        printf("class\t%u\t%s\n", c + 1, entry->name);
        for (unsigned bit = 0; bit < 32 && entry->perms[bit]; ++bit) {
            if (entry->perms[bit][0])
                printf("perm\t%s\t%u\t%s\n", entry->name, bit + 1, entry->perms[bit]);
        }
    }
    return ferror(stdout) ? 1 : 0;
}
