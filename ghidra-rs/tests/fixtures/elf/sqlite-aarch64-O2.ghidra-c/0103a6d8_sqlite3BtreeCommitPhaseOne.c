
ulong sqlite3BtreeCommitPhaseOne(long *param_1,undefined8 param_2)

{
  long *plVar1;
  undefined4 uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  bool bVar6;
  uint uVar7;
  long lVar8;
  ulong uVar9;
  uint uVar10;
  long lVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  undefined8 *puVar17;
  long lVar18;
  uint uVar19;
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  
  if ((char)param_1[2] != '\x02') {
    return 0;
  }
  lVar8 = *param_1;
  plVar1 = (long *)param_1[1];
  plVar1[1] = lVar8;
  if (*(char *)((long)plVar1 + 0x21) == '\0') goto LAB_0103a734;
  lVar18 = *plVar1;
  for (lVar11 = plVar1[2]; lVar11 != 0; lVar11 = *(long *)(lVar11 + 0x28)) {
    *(byte *)(lVar11 + 1) = *(byte *)(lVar11 + 1) & 0xfb;
  }
  if (*(char *)((long)plVar1 + 0x22) != '\0') goto LAB_0103a734;
  uVar19 = *(uint *)(plVar1 + 8);
  if (uVar19 < 2) {
    if (uVar19 != 0) goto LAB_0103a7e4;
  }
  else {
    uVar3 = 0;
    if (*(uint *)((long)plVar1 + 0x34) != 0) {
      uVar3 = sqlite3PendingByte / *(uint *)((long)plVar1 + 0x34);
    }
    uVar7 = *(uint *)(plVar1 + 7) / 5 + 1;
    uVar13 = 0;
    if (uVar7 != 0) {
      uVar13 = (uVar19 - 2) / uVar7;
    }
    iVar12 = 2;
    if (uVar13 * uVar7 + 1 == uVar3) {
      iVar12 = 3;
    }
    if (iVar12 + uVar13 * uVar7 != uVar19) {
LAB_0103a7e4:
      uVar3 = 0;
      if (*(uint *)((long)plVar1 + 0x34) != 0) {
        uVar3 = sqlite3PendingByte / *(uint *)((long)plVar1 + 0x34);
      }
      if (uVar19 != uVar3 + 1) {
        uVar3 = *(uint *)(*(long *)(plVar1[3] + 0x50) + 0x24);
        uVar3 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
        uVar3 = uVar3 >> 0x10 | uVar3 << 0x10;
        if (*(code **)(lVar8 + 0x150) == (code *)0x0) {
          uVar7 = uVar3;
        }
        else {
          uVar7 = *(uint *)(lVar8 + 0x28);
          if ((int)uVar7 < 1) {
            uVar9 = 0;
          }
          else {
            uVar9 = 0;
            puVar17 = (undefined8 *)(*(long *)(lVar8 + 0x20) + 8);
            do {
              if ((long *)*puVar17 == param_1) goto LAB_0103a890;
              uVar9 = uVar9 + 1;
              puVar17 = puVar17 + 4;
            } while (uVar7 != uVar9);
            uVar9 = (ulong)uVar7;
          }
LAB_0103a890:
          uVar7 = (**(code **)(lVar8 + 0x150))
                            (*(undefined8 *)(lVar8 + 0x140),
                             *(undefined8 *)(*(long *)(lVar8 + 0x20) + uVar9 * 0x20),uVar19,uVar3);
          if (uVar3 <= uVar7) {
            uVar7 = uVar3;
          }
          if (uVar7 == 0) goto LAB_0103a734;
        }
        uVar13 = *(uint *)(plVar1 + 7) / 5;
        if (uVar19 < 2) {
          iVar12 = 0;
          uVar10 = 0;
          if (*(uint *)((long)plVar1 + 0x34) != 0) {
            uVar10 = sqlite3PendingByte / *(uint *)((long)plVar1 + 0x34);
          }
        }
        else {
          uVar4 = uVar13 + 1;
          uVar14 = 0;
          if (uVar4 != 0) {
            uVar14 = (uVar19 - 2) / uVar4;
          }
          uVar10 = 0;
          if (*(uint *)((long)plVar1 + 0x34) != 0) {
            uVar10 = sqlite3PendingByte / *(uint *)((long)plVar1 + 0x34);
          }
          iVar12 = 2;
          if (uVar14 * uVar4 + 1 == uVar10) {
            iVar12 = 3;
          }
          iVar12 = iVar12 + uVar14 * uVar4;
        }
        uVar13 = uVar13 + 1;
        uVar14 = *(uint *)(plVar1 + 7) / 5;
        uVar4 = 0;
        if (uVar14 != 0) {
          uVar4 = ((uVar7 - uVar19) + uVar14 + iVar12) / uVar14;
        }
        uVar14 = uVar10 + 1;
        uVar4 = (uVar19 - uVar7) - uVar4;
        uVar4 = uVar4 - (uVar14 < uVar19 && uVar4 < uVar14);
        do {
          uVar15 = uVar4;
          if (uVar15 < 2) {
            uVar16 = 0;
          }
          else {
            uVar4 = 0;
            if (uVar13 != 0) {
              uVar4 = (uVar15 - 2) / uVar13;
            }
            iVar12 = 2;
            if (uVar4 * uVar13 + 1 == uVar10) {
              iVar12 = 3;
            }
            uVar16 = iVar12 + uVar4 * uVar13;
          }
          uVar4 = uVar15 - 1;
        } while ((uVar15 == uVar16) || (uVar15 == uVar14));
        if (uVar15 <= uVar19) {
          if (uVar15 < uVar19) {
            if ((plVar1[2] == 0) || (uVar13 = saveCursorsOnList(plVar1[2],0,0), uVar13 == 0)) {
              do {
                uVar13 = incrVacuumStep(plVar1,uVar15,uVar19,uVar7 == uVar3);
                uVar19 = uVar19 - 1;
                bVar6 = uVar13 == 0;
                if (uVar19 <= uVar15) break;
              } while (uVar13 == 0);
            }
            else {
              bVar6 = false;
            }
          }
          else {
            uVar13 = 0;
            bVar6 = true;
          }
          bVar5 = false;
          if (uVar13 != 0x65) {
            bVar5 = (bool)(bVar6 ^ 1);
          }
          if ((!bVar5) && (uVar3 != 0)) {
            uVar13 = sqlite3PagerWrite(*(undefined8 *)(plVar1[3] + 0x70),param_2);
            if (uVar7 == uVar3) {
              *(undefined4 *)(*(long *)(plVar1[3] + 0x50) + 0x20) = 0;
              *(undefined4 *)(*(long *)(plVar1[3] + 0x50) + 0x24) = 0;
            }
            auVar20._4_4_ = uVar15;
            auVar20._0_4_ = uVar15;
            auVar20._8_4_ = uVar15;
            auVar20._12_4_ = uVar15;
            auVar21._8_8_ = 0xfffffff8;
            auVar21._0_8_ = 0xfffffff0ffffffe8;
            auVar21 = NEON_ushl(auVar20,auVar21,4);
            *(uint *)(*(long *)(plVar1[3] + 0x50) + 0x1c) =
                 CONCAT13(auVar21[0xc],CONCAT12(auVar21[8],CONCAT11(auVar21[4],auVar21[0])));
            *(undefined1 *)((long)plVar1 + 0x23) = 1;
            *(uint *)(plVar1 + 8) = uVar15;
          }
          if (uVar13 != 0) {
            sqlite3PagerRollback(lVar18,param_2);
            return (ulong)uVar13;
          }
LAB_0103a734:
          lVar8 = *plVar1;
          if (*(char *)((long)plVar1 + 0x23) != '\0') {
            *(int *)(lVar8 + 0x20) = (int)plVar1[8];
          }
          uVar9 = sqlite3PagerCommitPhaseOne(lVar8,param_2,0);
          return uVar9;
        }
        uVar2 = 0x10fc2;
        goto LAB_0103a824;
      }
    }
  }
  uVar2 = 0x10fa7;
LAB_0103a824:
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar2,&DAT_01004379);
  return 0xb;
}

