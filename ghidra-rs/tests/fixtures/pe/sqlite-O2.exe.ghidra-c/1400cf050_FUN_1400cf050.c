
void FUN_1400cf050(longlong *param_1)

{
  char cVar1;
  short sVar2;
  int iVar3;
  longlong lVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  
  if ((char)param_1[5] == '\0') {
    if (*(char *)((longlong)param_1 + 0x2a) == '\0') {
      iVar7 = 1;
      iVar5 = 2000;
      iVar3 = 1;
      cVar1 = *(char *)((longlong)param_1 + 0x29);
    }
    else {
      iVar5 = (int)param_1[1];
      if (iVar5 - 10000U < 0xffffc687) goto LAB_1400cf1ba;
      iVar7 = *(int *)((longlong)param_1 + 0xc);
      iVar3 = (int)param_1[2];
      cVar1 = *(char *)((longlong)param_1 + 0x29);
    }
    if (cVar1 != '\0') {
LAB_1400cf1ba:
      param_1[4] = 0;
      param_1[5] = 0;
      param_1[2] = 0;
      param_1[3] = 0;
      *param_1 = 0;
      param_1[1] = 0;
      *(undefined1 *)((longlong)param_1 + 0x2e) = 1;
      return;
    }
    iVar6 = iVar7 + 0xc;
    if (2 < iVar7) {
      iVar6 = iVar7;
    }
    iVar5 = iVar5 - (uint)(iVar7 < 3);
    sVar2 = (short)((uint)(iVar5 * -0x147b) >> 0x10);
    lVar4 = (longlong)
            (((double)(int)(iVar3 + (iVar5 * 0x8ead + 0xa445afcU) / 100 +
                            (iVar6 * 0x4ab51 + 0x4ab51) / 10000 +
                           ((iVar5 * 0x147b >> 0x15) - (iVar5 * 0x147b >> 0x1f)) +
                           (int)(short)(((sVar2 >> 3) - (sVar2 >> 0xf)) + 2)) + -1524.5) *
            86400000.0);
    *param_1 = lVar4;
    *(undefined1 *)(param_1 + 5) = 1;
    if (*(char *)((longlong)param_1 + 0x2b) != '\0') {
      lVar4 = (longlong)((double)param_1[4] * 1000.0) +
              (longlong)(int)param_1[3] * 60000 +
              (longlong)*(int *)((longlong)param_1 + 0x14) * 3600000 + lVar4;
      *param_1 = lVar4;
      if (*(char *)((longlong)param_1 + 0x2c) != '\0') {
        *param_1 = lVar4 + (longlong)*(int *)((longlong)param_1 + 0x1c) * -60000;
        *(undefined2 *)((longlong)param_1 + 0x2a) = 0;
        *(undefined1 *)((longlong)param_1 + 0x2c) = 0;
        return;
      }
    }
  }
  return;
}

