
void computeHMS_part_0(long *param_1)

{
  int iVar1;
  double dVar2;
  
  if ((char)param_1[5] == '\0') {
    computeJD_part_0();
  }
  *(undefined1 *)((long)param_1 + 0x29) = 0;
  *(undefined1 *)((long)param_1 + 0x2b) = 1;
  dVar2 = (double)((int)(*param_1 + 43200000) + (int)((*param_1 + 43200000) / 86400000) * -86400000)
          / 1000.0;
  iVar1 = (int)dVar2;
  *(int *)((long)param_1 + 0x14) = iVar1 / 0xe10;
  *(int *)(param_1 + 3) = (iVar1 % 0xe10) / 0x3c;
  param_1[4] = (long)((double)((iVar1 % 0xe10) % 0x3c) + (dVar2 - (double)iVar1));
  return;
}

