
int modifyPagePointer(char *param_1,uint param_2,undefined4 param_3,char param_4)

{
  uint *puVar1;
  ulong uVar2;
  ushort uVar3;
  undefined4 uVar4;
  uint uVar5;
  undefined1 auVar6 [16];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  int iVar9;
  uint uVar10;
  long lVar11;
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auStack_78 [16];
  uint local_68;
  ushort local_64;
  ushort local_62;
  
  if (param_4 == '\x04') {
    uVar10 = **(uint **)(param_1 + 0x50);
    uVar10 = (uVar10 & 0xff00ff00) >> 8 | (uVar10 & 0xff00ff) << 8;
    if ((uVar10 >> 0x10 | uVar10 << 0x10) == param_2) {
      auVar12._4_4_ = param_3;
      auVar12._0_4_ = param_3;
      auVar12._8_4_ = param_3;
      auVar12._12_4_ = param_3;
      auVar6._8_8_ = 0xfffffff8;
      auVar6._0_8_ = 0xfffffff0ffffffe8;
      auVar13 = NEON_ushl(auVar12,auVar6,4);
      **(uint **)(param_1 + 0x50) =
           CONCAT13(auVar13[0xc],CONCAT12(auVar13[8],CONCAT11(auVar13[4],auVar13[0])));
      return 0;
    }
    uVar4 = 0x10e57;
  }
  else {
    if ((*param_1 == '\0') && (iVar9 = btreeInitPage(param_1), iVar9 != 0)) {
      return iVar9;
    }
    uVar3 = *(ushort *)(param_1 + 0x18);
    if (uVar3 != 0) {
      lVar11 = 0;
      uVar10 = 0;
      do {
        puVar1 = (uint *)(*(long *)(param_1 + 0x50) +
                         (ulong)(CONCAT11(*(undefined1 *)(*(long *)(param_1 + 0x60) + lVar11),
                                          ((undefined1 *)(*(long *)(param_1 + 0x60) + lVar11))[1]) &
                                *(ushort *)(param_1 + 0x1a)));
        if (param_4 == '\x03') {
          (**(code **)(param_1 + 0x80))(param_1,puVar1,auStack_78);
          if (local_64 < local_68) {
            uVar2 = (long)puVar1 + (ulong)local_62;
            if (*(long *)(param_1 + 0x50) + (ulong)*(uint *)(*(long *)(param_1 + 0x48) + 0x38) <
                uVar2) {
              uVar4 = 0x10e6a;
              goto LAB_0105e34c;
            }
            uVar5 = (*(uint *)(uVar2 - 4) & 0xff00ff00) >> 8 |
                    (*(uint *)(uVar2 - 4) & 0xff00ff) << 8;
            if (param_2 == (uVar5 >> 0x10 | uVar5 << 0x10)) {
              auVar14._4_4_ = param_3;
              auVar14._0_4_ = param_3;
              auVar14._8_4_ = param_3;
              auVar14._12_4_ = param_3;
              auVar7._8_8_ = 0xfffffff8;
              auVar7._0_8_ = 0xfffffff0ffffffe8;
              auVar13 = NEON_ushl(auVar14,auVar7,4);
              *(uint *)(uVar2 - 4) =
                   CONCAT13(auVar13[0xc],CONCAT12(auVar13[8],CONCAT11(auVar13[4],auVar13[0])));
              return 0;
            }
          }
        }
        else {
          uVar5 = (*puVar1 & 0xff00ff00) >> 8 | (*puVar1 & 0xff00ff) << 8;
          if ((uVar5 >> 0x10 | uVar5 << 0x10) == param_2) {
            auVar16._4_4_ = param_3;
            auVar16._0_4_ = param_3;
            auVar16._8_4_ = param_3;
            auVar16._12_4_ = param_3;
            auVar13._8_8_ = 0xfffffff8;
            auVar13._0_8_ = 0xfffffff0ffffffe8;
            auVar13 = NEON_ushl(auVar16,auVar13,4);
            *puVar1 = CONCAT13(auVar13[0xc],CONCAT12(auVar13[8],CONCAT11(auVar13[4],auVar13[0])));
            if (uVar10 != uVar3) {
              return 0;
            }
            break;
          }
        }
        lVar11 = lVar11 + 2;
        uVar10 = uVar10 + 1;
      } while ((ulong)uVar3 * 2 != lVar11);
    }
    if ((param_4 == '\x05') &&
       (uVar10 = *(uint *)(*(long *)(param_1 + 0x50) + (ulong)(byte)param_1[9] + 8),
       uVar10 = (uVar10 & 0xff00ff00) >> 8 | (uVar10 & 0xff00ff) << 8,
       (uVar10 >> 0x10 | uVar10 << 0x10) == param_2)) {
      auVar15._4_4_ = param_3;
      auVar15._0_4_ = param_3;
      auVar15._8_4_ = param_3;
      auVar15._12_4_ = param_3;
      auVar8._8_8_ = 0xfffffff8;
      auVar8._0_8_ = 0xfffffff0ffffffe8;
      auVar13 = NEON_ushl(auVar15,auVar8,4);
      *(uint *)(*(long *)(param_1 + 0x50) + (ulong)(byte)param_1[9] + 8) =
           CONCAT13(auVar13[0xc],CONCAT12(auVar13[8],CONCAT11(auVar13[4],auVar13[0])));
      return 0;
    }
    uVar4 = 0x10e7c;
  }
LAB_0105e34c:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar4,&DAT_01004379);
  return 0xb;
}

