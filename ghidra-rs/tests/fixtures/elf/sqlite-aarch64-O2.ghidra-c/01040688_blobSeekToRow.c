
ulong blobSeekToRow(uint *param_1,undefined8 param_2,undefined8 *param_3)

{
  char *pcVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  char *pcVar8;
  long lVar9;
  uint *puVar10;
  long lVar11;
  
  lVar11 = *(long *)(param_1 + 6);
  lVar9 = *(long *)(lVar11 + 0x70);
  *(undefined8 *)(lVar9 + 0x38) = param_2;
  iVar3 = *(int *)(lVar11 + 0x34);
  *(undefined2 *)(lVar9 + 0x40) = 4;
  if (iVar3 < 5) {
    uVar5 = sqlite3_step(*(undefined8 *)(param_1 + 6));
    iVar3 = (int)uVar5;
  }
  else {
    *(undefined4 *)(lVar11 + 0x34) = 4;
    uVar5 = sqlite3VdbeExec(lVar11);
    iVar3 = (int)uVar5;
  }
  if (iVar3 == 100) {
    pcVar8 = "null";
    lVar9 = **(long **)(lVar11 + 0x80);
    if ((ushort)param_1[2] < *(ushort *)(lVar9 + 0x4a)) {
      puVar10 = (uint *)(lVar9 + (ulong)(ushort)param_1[2] * 4 + 0x70);
      uVar4 = *puVar10;
      if (0xb < uVar4) {
        param_1[1] = puVar10[*(short *)(lVar9 + 0x48)];
        if (uVar4 < 0x80) {
          uVar4 = (uint)(byte)sqlite3SmallTypeSizes[uVar4];
        }
        else {
          uVar4 = uVar4 - 0xc >> 1;
        }
        *param_1 = uVar4;
        uVar6 = 0;
        lVar9 = *(long *)(lVar9 + 0x30);
        uVar5 = 0;
        bVar2 = *(byte *)(lVar9 + 1);
        lVar11 = *(long *)(lVar9 + 8);
        *(long *)(param_1 + 4) = lVar9;
        *(undefined1 *)(lVar11 + 0x13) = 1;
        *(byte *)(lVar9 + 1) = bVar2 | 0x10;
        goto LAB_0104082c;
      }
      pcVar1 = "real";
      if (uVar4 != 7) {
        pcVar1 = "integer";
      }
      pcVar8 = "null";
      if (uVar4 != 0) {
        pcVar8 = pcVar1;
      }
    }
    uVar6 = sqlite3MPrintf(*(undefined8 *)(param_1 + 8),"cannot open value of type %s",pcVar8);
    sqlite3_finalize(*(undefined8 *)(param_1 + 6));
    param_1[6] = 0;
    param_1[7] = 0;
    uVar5 = 1;
  }
  else if (*(long *)(param_1 + 6) == 0) {
    uVar6 = 0;
  }
  else {
    uVar4 = sqlite3_finalize(*(long *)(param_1 + 6));
    uVar6 = *(undefined8 *)(param_1 + 8);
    param_1[6] = 0;
    param_1[7] = 0;
    if (uVar4 == 0) {
      uVar6 = sqlite3MPrintf(uVar6,"no such rowid: %lld",param_2);
      uVar5 = 1;
    }
    else {
      uVar5 = (ulong)uVar4;
      uVar7 = sqlite3_errmsg();
      uVar6 = sqlite3MPrintf(uVar6,"%s",uVar7);
    }
  }
LAB_0104082c:
  *param_3 = uVar6;
  return uVar5;
}

