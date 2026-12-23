
uint subjournalPageIfRequired(long param_1)

{
  ulong uVar1;
  uint uVar2;
  uint uVar3;
  undefined4 uVar4;
  uint uVar5;
  uint uVar6;
  uint *puVar7;
  uint uVar8;
  long *plVar9;
  uint uVar10;
  ulong uVar11;
  int iVar12;
  long lVar13;
  undefined4 *puVar14;
  int iVar15;
  ulong uVar16;
  ulong uVar17;
  ulong uVar18;
  long lVar19;
  uint uVar20;
  undefined8 uVar21;
  long *plVar22;
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined4 local_24;
  
  plVar22 = *(long **)(param_1 + 0x28);
  uVar6 = *(uint *)(plVar22 + 0x10);
  uVar11 = (ulong)uVar6;
  if (0 < (int)uVar6) {
    uVar20 = *(uint *)(param_1 + 0x30);
    lVar13 = plVar22[0xf];
    uVar16 = 0;
    puVar14 = (undefined4 *)(lVar13 + 0x90);
    uVar5 = uVar6 - 2;
    do {
      lVar19 = lVar13 + uVar16 * 0x38;
      if (*(uint *)(lVar19 + 0x18) < uVar20) goto LAB_01050780;
      puVar7 = *(uint **)(lVar19 + 0x10);
      if (*puVar7 <= uVar20 - 1) {
LAB_01050820:
        if ((int)uVar6 <= (int)uVar16 + 1) goto LAB_01050888;
        uVar3 = (uVar6 - 2) - (int)uVar16;
        uVar16 = (uVar16 & 0xffffffff) + 1;
        if (uVar3 == 0) goto LAB_0105086c;
        uVar1 = (ulong)uVar3 + 1;
        uVar17 = uVar1 & 0x1fffffffe;
        uVar16 = uVar16 + uVar17;
        uVar18 = (ulong)uVar5 + 1 & 0x1fffffffe;
        do {
          uVar18 = uVar18 - 2;
          puVar14[-0xe] = 0;
          *puVar14 = 0;
          puVar14 = puVar14 + 0x1c;
        } while (uVar18 != 0);
        if (uVar1 != uVar17) {
LAB_0105086c:
          puVar14 = (undefined4 *)(lVar13 + uVar16 * 0x38 + 0x20);
          do {
            uVar5 = (int)uVar16 + 1;
            uVar16 = (ulong)uVar5;
            *puVar14 = 0;
            puVar14 = puVar14 + 0xe;
          } while ((int)uVar5 < (int)uVar6);
        }
LAB_01050888:
        iVar12 = DAT_01118564;
        if (*(char *)((long)plVar22 + 9) == '\x02') goto LAB_01050894;
        plVar9 = (long *)plVar22[0xb];
        if (*plVar9 == 0) {
          if ((*(char *)((long)plVar22 + 9) == '\x04') || (*(char *)((long)plVar22 + 0x1a) != '\0'))
          {
            lVar13 = *plVar22;
            iVar15 = 0x3f8;
            iVar12 = -1;
            plVar9[5] = 0;
            plVar9[4] = 0;
            plVar9[7] = 0;
            plVar9[6] = 0;
            plVar9[3] = 0;
            plVar9[2] = 0;
          }
          else {
            lVar13 = *plVar22;
            plVar9[3] = 0;
            plVar9[2] = 0;
            plVar9[5] = 0;
            plVar9[4] = 0;
            plVar9[7] = 0;
            plVar9[6] = 0;
            plVar9[9] = 0;
            plVar9[8] = 0;
            plVar9[1] = 0;
            *plVar9 = 0;
            if (iVar12 == 0) {
              uVar6 = (**(code **)(lVar13 + 0x28))(lVar13,0,plVar9,0x201e,0);
              if (uVar6 != 0) {
                return uVar6;
              }
              goto LAB_0105094c;
            }
            iVar15 = iVar12;
            if (iVar12 < 1) {
              iVar15 = 0x3f8;
            }
          }
          *(int *)(plVar9 + 1) = iVar15;
          *(int *)((long)plVar9 + 0xc) = iVar12;
          *plVar9 = (long)&MemJournalMethods;
          *(undefined4 *)(plVar9 + 7) = 0x201e;
          plVar9[8] = lVar13;
          plVar9[9] = 0;
        }
LAB_0105094c:
        uVar4 = *(undefined4 *)(param_1 + 0x30);
        auVar23._4_4_ = uVar4;
        auVar23._0_4_ = uVar4;
        auVar23._8_4_ = uVar4;
        auVar23._12_4_ = uVar4;
        uVar21 = *(undefined8 *)(param_1 + 8);
        auVar24._8_8_ = 0xfffffff8;
        auVar24._0_8_ = 0xfffffff0ffffffe8;
        auVar24 = NEON_ushl(auVar23,auVar24,4);
        lVar13 = (plVar22[0x18] + 4) * (ulong)*(uint *)((long)plVar22 + 0x3c);
        local_24 = CONCAT13(auVar24[0xc],CONCAT12(auVar24[8],CONCAT11(auVar24[4],auVar24[0])));
        uVar6 = (**(code **)(*(long *)plVar22[0xb] + 0x18))((long *)plVar22[0xb],&local_24,4,lVar13)
        ;
        if ((uVar6 != 0) ||
           (uVar6 = (**(code **)(*(long *)plVar22[0xb] + 0x18))
                              ((long *)plVar22[0xb],uVar21,(int)plVar22[0x18],lVar13 + 4),
           uVar6 != 0)) {
          return uVar6;
        }
        uVar20 = *(uint *)(param_1 + 0x30);
        uVar11 = (ulong)*(uint *)(plVar22 + 0x10);
LAB_01050894:
        *(int *)((long)plVar22 + 0x3c) = *(int *)((long)plVar22 + 0x3c) + 1;
        if ((int)uVar11 < 1) {
          return 0;
        }
        lVar19 = 0;
        lVar13 = 0;
        uVar6 = 0;
        do {
          if (uVar20 <= *(uint *)(plVar22[0xf] + lVar19 + 0x18)) {
            uVar5 = sqlite3BitvecSet(*(undefined8 *)(plVar22[0xf] + lVar19 + 0x10),uVar20);
            uVar11 = (ulong)*(uint *)(plVar22 + 0x10);
            uVar6 = uVar5 | uVar6;
          }
          lVar13 = lVar13 + 1;
          lVar19 = lVar19 + 0x38;
        } while (lVar13 < (int)uVar11);
        return uVar6;
      }
      uVar3 = uVar20 - 1;
      while (uVar10 = puVar7[2], uVar10 != 0) {
        uVar8 = 0;
        if (uVar10 != 0) {
          uVar8 = uVar3 / uVar10;
        }
        uVar3 = uVar3 - uVar8 * uVar10;
        puVar7 = *(uint **)(puVar7 + (ulong)uVar8 * 2 + 4);
        if (puVar7 == (uint *)0x0) goto LAB_01050820;
      }
      if (*puVar7 < 0xf81) {
        if ((*(byte *)((long)puVar7 + (ulong)(uVar3 >> 3) + 0x10) >> (ulong)(uVar3 & 7) & 1) == 0)
        goto LAB_01050820;
      }
      else {
        uVar10 = puVar7[(ulong)(uVar3 % 0x7c) + 4];
        if (uVar10 == 0) goto LAB_01050820;
        uVar8 = uVar3 % 0x7c;
        while (uVar10 != uVar3 + 1) {
          uVar2 = 0;
          if (uVar8 != 0x7b) {
            uVar2 = uVar8 + 1;
          }
          uVar10 = puVar7[(ulong)uVar2 + 4];
          uVar8 = uVar2;
          if (uVar10 == 0) goto LAB_01050820;
        }
      }
LAB_01050780:
      uVar16 = uVar16 + 1;
      uVar5 = uVar5 - 1;
      puVar14 = puVar14 + 0xe;
    } while (uVar16 != uVar11);
  }
  return 0;
}

