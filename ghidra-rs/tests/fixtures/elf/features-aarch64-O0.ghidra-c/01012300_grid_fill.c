
void grid_fill(void)

{
  int local_8;
  int local_4;
  
  for (local_4 = 0; local_4 < 4; local_4 = local_4 + 1) {
    for (local_8 = 0; local_8 < 5; local_8 = local_8 + 1) {
      *(int *)(grid + (long)local_8 * 4 + (long)local_4 * 0x14) = local_4 * 10 + local_8;
    }
  }
  return;
}

