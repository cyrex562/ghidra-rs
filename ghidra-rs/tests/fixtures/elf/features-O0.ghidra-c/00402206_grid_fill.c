
void grid_fill(void)

{
  int local_10;
  int local_c;
  
  for (local_10 = 0; local_10 < 4; local_10 = local_10 + 1) {
    for (local_c = 0; local_c < 5; local_c = local_c + 1) {
      *(int *)(grid + ((long)local_10 * 5 + (long)local_c) * 4) = local_10 * 10 + local_c;
    }
  }
  return;
}

