
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double catalog_total(void)

{
  gp = &__global_pointer_;
  return (double)_DAT_ram_01004b5c * _DAT_ram_01004b60 +
         (double)_DAT_ram_01004b44 * _DAT_ram_01004b48 +
         (double)_DAT_ram_01004b2c * _DAT_ram_01004b30 + 0.0;
}

