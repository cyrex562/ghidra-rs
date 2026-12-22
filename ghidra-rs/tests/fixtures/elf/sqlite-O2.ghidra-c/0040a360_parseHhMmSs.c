
bool parseHhMmSs(long param_1,long param_2)

{
  byte *pbVar1;
  byte bVar2;
  char cVar3;
  int iVar4;
  int iVar5;
  ulong uVar6;
  byte *pbVar7;
  long in_FS_OFFSET;
  bool bVar8;
  double dVar9;
  double dVar10;
  undefined4 local_34;
  undefined4 local_30;
  int local_2c;
  int local_28;
  int local_24;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  iVar4 = getDigits(param_1,"20c:20e",&local_34);
  if (iVar4 == 2) {
    if (*(char *)(param_1 + 5) == ':') {
      iVar4 = getDigits(param_1 + 6,&DAT_004b787b,&local_2c);
      if (iVar4 != 1) goto LAB_0040a438;
      if ((*(char *)(param_1 + 8) == '.') &&
         (uVar6 = (ulong)*(byte *)(param_1 + 9), (sqlite3CtypeMap[uVar6] & 4) != 0)) {
        dVar9 = 1.0;
        pbVar7 = (byte *)(param_1 + 9);
        dVar10 = 0.0;
        do {
          cVar3 = (char)uVar6;
          uVar6 = (ulong)pbVar7[1];
          dVar9 = dVar9 * 10.0;
          pbVar7 = pbVar7 + 1;
          dVar10 = (dVar10 * 10.0 + (double)(int)cVar3) - 48.0;
        } while ((sqlite3CtypeMap[uVar6] & 4) != 0);
        dVar9 = dVar10 / dVar9 + (double)local_2c;
      }
      else {
        pbVar7 = (byte *)(param_1 + 8);
        dVar9 = (double)local_2c + 0.0;
      }
    }
    else {
      local_2c = 0;
      pbVar7 = (byte *)(param_1 + 5);
      dVar9 = 0.0;
    }
    *(undefined1 *)(param_2 + 0x2b) = 1;
    *(undefined2 *)(param_2 + 0x28) = 0;
    *(double *)(param_2 + 0x20) = dVar9;
    *(ulong *)(param_2 + 0x14) = CONCAT44(local_30,local_34);
    bVar2 = sqlite3CtypeMap[*pbVar7];
    while ((bVar2 & 1) != 0) {
      pbVar1 = pbVar7 + 1;
      pbVar7 = pbVar7 + 1;
      bVar2 = sqlite3CtypeMap[*pbVar1];
    }
    *(undefined4 *)(param_2 + 0x1c) = 0;
    bVar2 = *pbVar7;
    if (bVar2 == 0x2d) {
      iVar4 = -1;
LAB_0040a4e6:
      iVar5 = getDigits(pbVar7 + 1,"20b:20e",&local_28,&local_24);
      if (iVar5 != 2) goto LAB_0040a438;
      pbVar7 = pbVar7 + 6;
      *(int *)(param_2 + 0x1c) = (local_28 * 0x3c + local_24) * iVar4;
LAB_0040a464:
      while ((sqlite3CtypeMap[*pbVar7] & 1) != 0) {
        pbVar7 = pbVar7 + 1;
      }
      *(undefined1 *)(param_2 + 0x2d) = 1;
      bVar2 = *pbVar7;
    }
    else {
      if (bVar2 == 0x2b) {
        iVar4 = 1;
        goto LAB_0040a4e6;
      }
      pbVar7 = pbVar7 + 1;
      if ((bVar2 & 0xdf) == 0x5a) goto LAB_0040a464;
    }
    bVar8 = bVar2 != 0;
    if (!bVar8) {
      *(bool *)(param_2 + 0x2c) = *(int *)(param_2 + 0x1c) != 0;
      goto LAB_0040a43d;
    }
  }
LAB_0040a438:
  bVar8 = true;
LAB_0040a43d:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return bVar8;
}

