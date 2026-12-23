
ulong sqlite3WalFindFrame(long param_1,int param_2,uint *param_3)

{
  long lVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  bool bVar5;
  uint uVar6;
  ulong uVar7;
  int iVar8;
  int iVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  ulong uVar15;
  long local_60;
  int local_58;
  
  uVar6 = *(uint *)(param_1 + 0x58);
  if ((uVar6 == 0) || ((*(short *)(param_1 + 0x3c) == 0 && (*(char *)(param_1 + 0x46) == '\0')))) {
    *param_3 = 0;
  }
  else {
    iVar8 = (int)((ulong)(*(int *)(param_1 + 0x78) + 0x1000) + 0xffffffff021 >> 0xc);
    iVar9 = (int)((ulong)(uVar6 + 0x1000) + 0xffffffff021 >> 0xc);
    if (iVar8 <= iVar9) {
      uVar3 = param_2 * 0x17f & 0x1fff;
      uVar15 = (long)iVar9;
      do {
        if (((long)uVar15 < (long)*(int *)(param_1 + 0x28)) &&
           (local_60 = *(long *)(*(long *)(param_1 + 0x30) + uVar15 * 8), local_60 != 0)) {
          uVar7 = 0;
        }
        else {
          uVar7 = walIndexPageRealloc(param_1,uVar15 & 0xffffffff,&local_60);
          if (local_60 == 0) {
            uVar6 = (uint)uVar7;
            if (uVar6 < 2) {
              uVar6 = 1;
            }
            return (ulong)uVar6;
          }
        }
        lVar1 = local_60 + 0x4000;
        if (uVar15 == 0) {
          local_60 = local_60 + 0x88;
          local_58 = 0;
        }
        else {
          local_58 = (int)uVar15 * 0x1000 + -0x22;
        }
        if ((int)uVar7 != 0) {
          return uVar7;
        }
        uVar4 = *(ushort *)(lVar1 + (ulong)uVar3 * 2);
        uVar14 = (uint)uVar4;
        if (uVar4 != 0) {
          uVar12 = 0xffffdfff;
          uVar13 = uVar3;
          uVar11 = 0;
          do {
            uVar2 = local_58 + uVar14;
            uVar10 = uVar11;
            if (((uVar2 <= uVar6) && (*(uint *)(param_1 + 0x78) <= uVar2)) &&
               (uVar10 = uVar2, *(int *)(local_60 + (ulong)uVar14 * 4 + -4) != param_2)) {
              uVar10 = uVar11;
            }
            bVar5 = 0xfffffffe < uVar12;
            uVar12 = uVar12 + 1;
            if (bVar5) {
              sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xf857,&DAT_01004379)
              ;
              return 0xb;
            }
            uVar13 = uVar13 + 1 & 0x1fff;
            uVar14 = (uint)*(ushort *)(lVar1 + (ulong)uVar13 * 2);
            uVar11 = uVar10;
          } while (uVar14 != 0);
          if (uVar10 != 0) goto LAB_010521d0;
        }
        bVar5 = (long)iVar8 < (long)uVar15;
        uVar15 = uVar15 - 1;
      } while (bVar5);
    }
    uVar10 = 0;
LAB_010521d0:
    *param_3 = uVar10;
  }
  return 0;
}

