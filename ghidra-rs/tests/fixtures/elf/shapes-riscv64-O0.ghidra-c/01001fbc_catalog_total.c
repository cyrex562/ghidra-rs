
double catalog_total(void)

{
  int local_1c;
  double local_18;
  
  gp = &__global_pointer_;
  local_18 = 0.0;
  for (local_1c = 0; local_1c < 3; local_1c = local_1c + 1) {
    local_18 = (double)*(int *)(&DAT_ram_0100527c + (long)local_1c * 0x18) *
               *(double *)(&DAT_ram_01005280 + (long)local_1c * 0x18) + local_18;
  }
  return local_18;
}

