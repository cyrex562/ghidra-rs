
void computeYMD_HMS(ulong *param_1)

{
  char cVar1;
  int iVar2;
  ulong uVar3;
  int iVar4;
  uint uVar5;
  long lVar6;
  int iVar7;
  int iVar8;
  double dVar9;
  
  if (*(char *)((long)param_1 + 0x2a) == '\0') {
    if ((char)param_1[5] == '\0') {
      lVar6 = 0x10;
      iVar2 = 1;
      param_1[1] = 0x1000007d0;
    }
    else {
      if (0x1a6401072fdff < *param_1) {
        param_1[3] = 0;
        param_1[2] = 0;
        param_1[5] = 0;
        param_1[4] = 0;
        param_1[1] = 0;
        *param_1 = 0;
        *(undefined1 *)((long)param_1 + 0x2e) = 1;
        cVar1 = *(char *)((long)param_1 + 0x2b);
        goto joined_r0x010f3870;
      }
      uVar3 = (*param_1 + 43200000) / 86400000;
      iVar4 = (int)(((double)uVar3 + -1867216.25) / 36524.25);
      iVar2 = iVar4 + 3;
      if (-1 < iVar4) {
        iVar2 = iVar4;
      }
      iVar4 = (((int)uVar3 + iVar4) - (iVar2 >> 2)) + 0x5f5;
      uVar5 = (uint)(((double)iVar4 + -122.1) / 365.25);
      iVar4 = iVar4 - ((uVar5 & 0x7fff) * 0x8ead) / 100;
      iVar7 = (int)((double)iVar4 / 30.6001);
      iVar8 = -0xd;
      if (iVar7 < 0xe) {
        iVar8 = -1;
      }
      iVar2 = -0x126c;
      if (iVar8 + iVar7 < 3) {
        iVar2 = -0x126b;
      }
      *(int *)((long)param_1 + 0xc) = iVar8 + iVar7;
      *(int *)(param_1 + 2) = iVar4 - (int)((double)iVar7 * 30.6001);
      iVar2 = iVar2 + uVar5;
      lVar6 = 8;
    }
    *(int *)((long)param_1 + lVar6) = iVar2;
    *(undefined1 *)((long)param_1 + 0x2a) = 1;
    cVar1 = *(char *)((long)param_1 + 0x2b);
  }
  else {
    cVar1 = *(char *)((long)param_1 + 0x2b);
  }
joined_r0x010f3870:
  if (cVar1 == '\0') {
    computeJD();
    *(undefined1 *)((long)param_1 + 0x29) = 0;
    dVar9 = (double)((long)(*param_1 + 43200000) % 86400000) / 1000.0;
    iVar2 = (int)dVar9;
    *(int *)((long)param_1 + 0x14) = iVar2 / 0xe10;
    *(int *)(param_1 + 3) = (iVar2 % 0xe10) / 0x3c;
    param_1[4] = (ulong)((dVar9 - (double)iVar2) + (double)((iVar2 % 0xe10) % 0x3c));
    *(undefined1 *)((long)param_1 + 0x2b) = 1;
    return;
  }
  return;
}

