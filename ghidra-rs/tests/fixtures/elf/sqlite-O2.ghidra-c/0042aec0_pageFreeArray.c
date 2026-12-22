
int pageFreeArray(long param_1,int param_2,int param_3,long param_4)

{
  byte bVar1;
  byte bVar2;
  ushort uVar3;
  long lVar4;
  ulong uVar5;
  ulong uVar6;
  ulong uVar7;
  ulong uVar8;
  ulong uVar9;
  ulong uVar10;
  int iVar11;
  ulong uVar12;
  long lVar13;
  uint uVar14;
  
  iVar11 = 0;
  uVar12 = (ulong)param_2;
  uVar9 = 0;
  lVar13 = uVar12 * 2;
  bVar1 = *(byte *)(param_1 + 9);
  lVar4 = *(long *)(param_1 + 0x50);
  bVar2 = *(byte *)(param_1 + 10);
  uVar6 = (ulong)*(uint *)(*(long *)(param_1 + 0x48) + 0x38) + lVar4;
  uVar7 = 0;
  do {
    uVar5 = *(ulong *)(*(long *)(param_4 + 0x10) + lVar13 * 4);
    if (((ulong)((int)(bVar1 + 8 + (uint)bVar2) + lVar4) <= uVar5) && (uVar5 < uVar6)) {
      uVar3 = *(ushort *)(*(long *)(param_4 + 0x18) + lVar13);
      uVar10 = (ulong)uVar3;
      uVar8 = uVar10 + uVar5;
      if (uVar8 == uVar9) {
        uVar7 = (ulong)((uint)uVar3 + (int)uVar7);
      }
      else {
        if (uVar9 != 0) {
          freeSpace(param_1,(short)uVar9 - (short)lVar4,uVar7 & 0xffff);
          uVar10 = (ulong)(uint)uVar3;
        }
        uVar7 = uVar10;
        if (uVar6 < uVar8) {
          return 0;
        }
      }
      iVar11 = iVar11 + 1;
      uVar9 = uVar5;
    }
    uVar14 = (int)uVar12 + 1;
    uVar12 = (ulong)uVar14;
    lVar13 = lVar13 + 2;
    if (param_2 + param_3 <= (int)uVar14) {
      if (uVar9 != 0) {
        freeSpace(param_1,(short)uVar9 - (short)lVar4,uVar7 & 0xffff);
      }
      return iVar11;
    }
  } while( true );
}

