
int blobSeekToRow(uint *param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  long lVar2;
  long lVar3;
  int iVar4;
  uint uVar5;
  undefined8 uVar6;
  char *pcVar7;
  
  lVar2 = *(long *)(param_1 + 6);
  lVar3 = *(long *)(lVar2 + 0x70);
  *(undefined2 *)(lVar3 + 0x40) = 4;
  *(undefined8 *)(lVar3 + 0x38) = param_2;
  if (*(int *)(lVar2 + 0x34) < 5) {
    iVar4 = sqlite3_step(lVar2);
  }
  else {
    *(undefined4 *)(lVar2 + 0x34) = 4;
    iVar4 = sqlite3VdbeExec(lVar2);
  }
  if (iVar4 != 100) {
    uVar6 = 0;
    if (*(long *)(param_1 + 6) != 0) {
      iVar4 = sqlite3_finalize(*(long *)(param_1 + 6));
      param_1[6] = 0;
      param_1[7] = 0;
      if (iVar4 == 0) {
        uVar6 = sqlite3MPrintf(*(undefined8 *)(param_1 + 8),"no such rowid: %lld",param_2);
        iVar4 = 1;
      }
      else {
        uVar6 = sqlite3_errmsg(*(undefined8 *)(param_1 + 8));
        uVar6 = sqlite3MPrintf(*(undefined8 *)(param_1 + 8),&DAT_004b7643,uVar6);
      }
    }
    goto LAB_004b4dc7;
  }
  lVar2 = **(long **)(lVar2 + 0x80);
  uVar1 = (ushort)param_1[2];
  if (uVar1 < *(ushort *)(lVar2 + 0x4a)) {
    uVar5 = *(uint *)(lVar2 + 0x70 + (ulong)uVar1 * 4);
    if (0xb < uVar5) {
      param_1[1] = *(uint *)(lVar2 + 0x70 +
                            (long)(int)((int)*(short *)(lVar2 + 0x48) + (uint)uVar1) * 4);
      if (uVar5 < 0x80) {
        uVar5 = (uint)(byte)(&sqlite3SmallTypeSizes)[uVar5];
      }
      else {
        uVar5 = (uVar5 >> 1) - 6;
      }
      *param_1 = uVar5;
      lVar2 = *(long *)(lVar2 + 0x30);
      uVar6 = 0;
      iVar4 = 0;
      *(long *)(param_1 + 4) = lVar2;
      *(byte *)(lVar2 + 1) = *(byte *)(lVar2 + 1) | 0x10;
      *(undefined1 *)(*(long *)(lVar2 + 8) + 0x13) = 1;
      goto LAB_004b4dc7;
    }
    if (uVar5 == 0) goto LAB_004b4e60;
    pcVar7 = "integer";
    if (uVar5 == 7) {
      pcVar7 = "real";
    }
  }
  else {
LAB_004b4e60:
    pcVar7 = "null";
  }
  uVar6 = sqlite3MPrintf(*(undefined8 *)(param_1 + 8),"cannot open value of type %s",pcVar7);
  sqlite3_finalize(*(undefined8 *)(param_1 + 6));
  iVar4 = 1;
  param_1[6] = 0;
  param_1[7] = 0;
LAB_004b4dc7:
  *param_3 = uVar6;
  return iVar4;
}

