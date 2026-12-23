
void FUN_1400cf880(ulonglong *param_1)

{
  char cVar1;
  double dVar2;
  uint uVar3;
  longlong lVar4;
  int iVar5;
  ulonglong uVar6;
  int iVar7;
  
  if (*(char *)((longlong)param_1 + 0x2a) == '\0') {
    if ((char)param_1[5] == '\0') {
      param_1[1] = 0x1000007d0;
      iVar5 = 1;
      lVar4 = 0x10;
    }
    else {
      if (0x1a6401072fdff < *param_1) {
        param_1[4] = 0;
        param_1[5] = 0;
        param_1[2] = 0;
        param_1[3] = 0;
        *param_1 = 0;
        param_1[1] = 0;
        *(undefined1 *)((longlong)param_1 + 0x2e) = 1;
        goto LAB_1400cf8c7;
      }
      uVar6 = (*param_1 + 43200000) / 86400000;
      iVar7 = (int)(((double)uVar6 + -1867216.25) / 36524.25);
      iVar5 = iVar7 + 3;
      if (-1 < iVar7) {
        iVar5 = iVar7;
      }
      iVar7 = ((iVar7 + (int)uVar6) - (iVar5 >> 2)) + 0x5f5;
      uVar3 = (uint)(((double)iVar7 + -122.1) / 365.25);
      iVar7 = iVar7 - ((uVar3 & 0x7fff) * 0x8ead) / 100;
      dVar2 = (double)iVar7 / 30.6001;
      iVar5 = (int)dVar2;
      *(int *)(param_1 + 2) = iVar7 - (int)((double)(int)dVar2 * 30.6001);
      iVar5 = (-(uint)(iVar5 < 0xe) | 0xfffffff3) + iVar5;
      *(int *)((longlong)param_1 + 0xc) = iVar5;
      iVar5 = (2 < iVar5 ^ 0xffffed95) + uVar3;
      lVar4 = 8;
    }
    *(int *)((longlong)param_1 + lVar4) = iVar5;
    *(undefined1 *)((longlong)param_1 + 0x2a) = 1;
    cVar1 = *(char *)((longlong)param_1 + 0x2b);
  }
  else {
LAB_1400cf8c7:
    cVar1 = *(char *)((longlong)param_1 + 0x2b);
  }
  if (cVar1 == '\0') {
    FUN_1400cf050((longlong *)param_1);
    dVar2 = (double)(longlong)
                    (((longlong)(*param_1 + 43200000) / 86400000) * -86400000 + *param_1 + 43200000)
            / 1000.0;
    *(int *)((longlong)param_1 + 0x14) = (int)dVar2 / 0xe10;
    iVar5 = (int)dVar2 % 0xe10;
    *(int *)(param_1 + 3) = iVar5 / 0x3c;
    param_1[4] = (ulonglong)((double)(iVar5 % 0x3c) + (dVar2 - (double)(int)dVar2));
    *(undefined1 *)((longlong)param_1 + 0x29) = 0;
    *(undefined1 *)((longlong)param_1 + 0x2b) = 1;
  }
  return;
}

