
long pageFindSlot(long param_1,int param_2,undefined4 *param_3)

{
  ushort *puVar1;
  undefined4 uVar2;
  long lVar3;
  long lVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  ulong uVar9;
  uint uVar10;
  
  lVar4 = *(long *)(param_1 + 0x50);
  uVar9 = (ulong)*(byte *)(param_1 + 9) + 1;
  iVar5 = *(int *)(*(long *)(param_1 + 0x48) + 0x38);
  uVar7 = iVar5 - param_2;
  uVar10 = (uint)(*(ushort *)(lVar4 + uVar9) >> 8) | (*(ushort *)(lVar4 + uVar9) & 0xff00ff) << 8;
  while( true ) {
    if ((int)uVar7 < (int)uVar10) {
      if ((int)uVar10 <= iVar5 + -4) {
        return 0;
      }
      uVar2 = 0x10679;
      goto LAB_01078e28;
    }
    puVar1 = (ushort *)(lVar4 + (ulong)uVar10);
    uVar6 = (uint)(puVar1[1] >> 8) | (puVar1[1] & 0xff00ff) << 8;
    uVar8 = uVar6 - param_2;
    if (-1 < (int)uVar8) break;
    uVar8 = (uint)(*puVar1 >> 8) | (*puVar1 & 0xff00ff) << 8;
    uVar6 = uVar6 + uVar10;
    uVar9 = (ulong)uVar10;
    uVar10 = uVar8;
    if (uVar8 <= uVar6) {
      if (uVar8 != 0) {
        uVar2 = 0x10672;
LAB_01078e28:
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar2,&DAT_01004379);
        *param_3 = 0xb;
      }
      return 0;
    }
  }
  if (uVar8 < 4) {
    lVar3 = lVar4 + (ulong)*(byte *)(param_1 + 9);
    if (*(byte *)(lVar3 + 7) < 0x3a) {
      *(ushort *)(lVar4 + uVar9) = *puVar1;
      *(char *)(lVar3 + 7) = *(char *)(lVar3 + 7) + (char)uVar8;
      return lVar4 + (ulong)(uVar8 + uVar10);
    }
    return 0;
  }
  if (uVar8 + uVar10 <= uVar7) {
    puVar1[1] = (ushort)(uVar8 >> 8) & 0xff | (ushort)((uVar8 & 0xff00ff) << 8);
    return lVar4 + (ulong)(uVar8 + uVar10);
  }
  uVar2 = 0x10664;
  goto LAB_01078e28;
}

