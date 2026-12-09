
void FUN_00401c70(void)

{
  int local_c;
  int local_8;
  
  for (local_8 = 0; local_8 < 4; local_8 = local_8 + 1) {
    for (local_c = 0; local_c < 5; local_c = local_c + 1) {
      *(int *)(&DAT_00405128 + local_c * 4 + local_8 * 0x14) = local_8 * 10 + local_c;
    }
  }
  return;
}

