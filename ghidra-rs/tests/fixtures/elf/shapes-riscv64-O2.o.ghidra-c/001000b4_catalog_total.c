
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double catalog_total(void)

{
  return (double)_DAT_ram_00100aec * _DAT_ram_00100af0 +
         (double)_DAT_ram_00100ad4 * _DAT_ram_00100ad8 +
         (double)_DAT_ram_00100abc * _DAT_ram_00100ac0 + 0.0;
}

