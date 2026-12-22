
undefined8 btreeInitPage(undefined1 *param_1)

{
  byte bVar1;
  uint uVar2;
  long lVar3;
  ushort uVar4;
  int iVar5;
  undefined8 uVar6;
  undefined1 *puVar7;
  
  puVar7 = (undefined1 *)((ulong)(byte)param_1[9] + *(long *)(param_1 + 0x50));
  lVar3 = *(long *)(param_1 + 0x48);
  iVar5 = decodeFlags(param_1,*puVar7);
  uVar6 = 0x10817;
  if (iVar5 == 0) {
    bVar1 = param_1[10];
    iVar5 = *(int *)(lVar3 + 0x34);
    param_1[0xc] = 0;
    *(ushort *)(param_1 + 0x12) = (byte)param_1[9] + 8 + (ushort)bVar1;
    *(short *)(param_1 + 0x1a) = (short)iVar5 + -1;
    uVar2 = *(uint *)(lVar3 + 0x38);
    *(undefined1 **)(param_1 + 0x60) = puVar7 + (ulong)bVar1 + 8;
    *(ulong *)(param_1 + 0x58) = (ulong)uVar2 + *(long *)(param_1 + 0x50);
    *(ulong *)(param_1 + 0x68) = *(long *)(param_1 + 0x50) + (ulong)bVar1;
    uVar4 = *(ushort *)(puVar7 + 3) << 8 | *(ushort *)(puVar7 + 3) >> 8;
    *(ushort *)(param_1 + 0x18) = uVar4;
    if ((uint)uVar4 <= (iVar5 - 8U) / 6) {
      *param_1 = 1;
      lVar3 = *(long *)(lVar3 + 8);
      *(undefined4 *)(param_1 + 0x14) = 0xffffffff;
      if ((*(byte *)(lVar3 + 0x32) & 0x20) == 0) {
        return 0;
      }
      uVar6 = btreeCellSizeCheck_constprop_0(param_1);
      return uVar6;
    }
    uVar6 = 0x10825;
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar6,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

