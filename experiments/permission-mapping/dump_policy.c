/* Offline inspection only: never load or change a policy. */
#include <stdio.h>
#include <stdlib.h>
#include <sepol/policydb.h>
#include <sepol/policydb/policydb.h>

static void permissions(const char *class_name, const symtab_t *symbols)
{
    if (!symbols || !symbols->table)
        return;
    for (unsigned i = 0; i < symbols->table->size; ++i) {
        for (hashtab_ptr_t node = symbols->table->htable[i]; node; node = node->next) {
            const perm_datum_t *perm = node->datum;
            printf("perm\t%s\t%u\t%s\n", class_name, perm->s.value, node->key);
        }
    }
}

int main(int argc, char **argv)
{
    sepol_policy_file_t *pf = NULL;
    sepol_policydb_t *db = NULL;
    FILE *input = NULL;
    int rc = EXIT_FAILURE;
    if (argc != 2 || !(input = fopen(argv[1], "rb")))
        goto out;
    if (sepol_policy_file_create(&pf) || sepol_policydb_create(&db))
        goto out;
    sepol_policy_file_set_fp(pf, input);
    if (sepol_policydb_read(db, pf))
        goto out;

    const policydb_t *p = &db->p;
    for (unsigned i = 0; i < p->p_classes.nprim; ++i) {
        const class_datum_t *class_data = p->class_val_to_struct[i];
        const char *name = p->p_class_val_to_name[i];
        if (!class_data || !name)
            goto out;
        printf("class\t%u\t%s\n", i + 1, name);
        if (class_data->comdatum)
            permissions(name, &class_data->comdatum->permissions);
        permissions(name, &class_data->permissions);
    }
    rc = ferror(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
out:
    if (db) sepol_policydb_free(db);
    if (pf) sepol_policy_file_free(pf);
    if (input) fclose(input);
    if (rc) fprintf(stderr, "Unable to inspect binary policy\n");
    return rc;
}
