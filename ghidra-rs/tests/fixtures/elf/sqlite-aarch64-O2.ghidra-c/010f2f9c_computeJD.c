
void computeJD(long *param_1)

{
  int iVar1;
  char cVar2;
  int iVar3;
  long lVar4;
  int iVar5;
  int iVar6;
  
  if ((char)param_1[5] == '\0') {
    if (*(char *)((long)param_1 + 0x2a) == '\0') {
      iVar6 = 1;
      iVar5 = 2000;
      iVar3 = 1;
      cVar2 = *(char *)((long)param_1 + 0x29);
    }
    else {
      iVar5 = (int)param_1[1];
      if (iVar5 - 10000U < 0xffffc687) goto LAB_010f3108;
      iVar6 = *(int *)((long)param_1 + 0xc);
      iVar3 = (int)param_1[2];
      cVar2 = *(char *)((long)param_1 + 0x29);
    }
    if (cVar2 != '\0') {
LAB_010f3108:
      param_1[3] = 0;
      param_1[2] = 0;
      param_1[5] = 0;
      param_1[4] = 0;
      param_1[1] = 0;
      *param_1 = 0;
      *(undefined1 *)((long)param_1 + 0x2e) = 1;
      return;
    }
    iVar1 = iVar6 + 0xc;
    if (2 < iVar6) {
      iVar1 = iVar6;
    }
    iVar5 = iVar5 - (uint)(iVar6 < 3);
    *(undefined1 *)(param_1 + 5) = 1;
    lVar4 = (long)(((double)(int)(((iVar5 * -0x147b >> 0x13) - (iVar5 * -0x147b >> 0x1f)) +
                                  ((iVar5 * 0x147b >> 0x15) - (iVar5 * 0x147b >> 0x1f)) +
                                  (iVar1 * 0x4ab51 + 0x4ab51) / 10000 + iVar3 +
                                  (iVar5 * 0x8ead + 0xa445afcU) / 100 + 2) + -1524.5) * 86400000.0);
    *param_1 = lVar4;
    if (*(char *)((long)param_1 + 0x2b) != '\0') {
      lVar4 = (long)((double)param_1[4] * 1000.0) +
              (long)*(int *)((long)param_1 + 0x14) * 3600000 + (long)(int)param_1[3] * 60000 + lVar4
      ;
      *param_1 = lVar4;
      if (*(char *)((long)param_1 + 0x2c) != '\0') {
        *(undefined2 *)((long)param_1 + 0x2a) = 0;
        *(undefined1 *)((long)param_1 + 0x2c) = 0;
        *param_1 = lVar4 + (long)*(int *)((long)param_1 + 0x1c) * -60000;
        return;
      }
    }
  }
  return;
}

