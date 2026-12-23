
ulonglong FUN_140026f50(longlong param_1,int param_2,int param_3)

{
  uint uVar1;
  undefined *puVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  uint uVar8;
  uint *puVar9;
  undefined8 uVar10;
  undefined4 extraout_var;
  ulonglong uVar11;
  longlong lVar12;
  longlong lVar13;
  int iVar14;
  longlong *plVar15;
  ulonglong uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  longlong lVar20;
  longlong lVar21;
  bool bVar22;
  uint local_70 [2];
  longlong local_68 [2];
  longlong local_58;
  longlong local_50;
  undefined4 local_44;
  
  if (*(uint *)(param_1 + 0x30) != 0) {
    return (ulonglong)*(uint *)(param_1 + 0x30);
  }
  if (*(int *)(param_1 + 0x80) <= param_3) {
    return 0;
  }
  iVar14 = (uint)(param_2 != 1) + param_3;
  if (iVar14 < *(int *)(param_1 + 0x80)) {
    lVar20 = (ulonglong)(param_2 != 1) + (longlong)param_3;
    lVar21 = lVar20 * 0x38 + 0x10;
    do {
      FUN_140027dd0(*(longlong *)(*(longlong *)(param_1 + 0x78) + lVar21));
      lVar20 = lVar20 + 1;
      lVar21 = lVar21 + 0x38;
    } while (lVar20 < *(int *)(param_1 + 0x80));
  }
  *(int *)(param_1 + 0x80) = iVar14;
  if (param_2 == 1) {
    if (*(int *)(*(longlong *)(param_1 + 0x78) + 0x20 + (longlong)iVar14 * 0x38) == 0) {
      return 0;
    }
    puVar2 = (undefined *)**(undefined8 **)(param_1 + 0x58);
    if (puVar2 == (undefined *)0x0) {
      return 0;
    }
    lVar20 = *(longlong *)(param_1 + 0x78) + (longlong)iVar14 * 0x38;
    uVar11 = 0;
    if (puVar2 == &DAT_1400fe6d0) {
      uVar11 = FUN_140023b30((longlong)*(undefined8 **)(param_1 + 0x58),
                             (ulonglong)*(uint *)(lVar20 + 0x1c) *
                             (*(longlong *)(param_1 + 0xc0) + 4));
    }
    *(undefined4 *)(param_1 + 0x3c) = *(undefined4 *)(lVar20 + 0x1c);
    return uVar11;
  }
  lVar20 = *(longlong *)(param_1 + 0x120);
  if ((lVar20 == 0) && (**(longlong **)(param_1 + 0x50) == 0)) {
    return 0;
  }
  if (iVar14 == 0) {
LAB_14002711c:
    *(undefined4 *)(param_1 + 0x20) = *(undefined4 *)(param_1 + 0x24);
    *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
    if (lVar20 != 0) {
      if (*(char *)(lVar20 + 0x40) == '\0') {
        uVar8 = 0;
      }
      else {
        uVar18 = *(uint *)(lVar20 + 0x58);
        puVar3 = (undefined8 *)**(longlong **)(lVar20 + 0x30);
        uVar10 = *puVar3;
        uVar4 = puVar3[1];
        uVar5 = puVar3[3];
        uVar6 = puVar3[4];
        uVar7 = puVar3[5];
        *(undefined8 *)(lVar20 + 0x58) = puVar3[2];
        *(undefined8 *)(lVar20 + 0x60) = uVar5;
        *(undefined8 *)(lVar20 + 0x48) = uVar10;
        *(undefined8 *)(lVar20 + 0x50) = uVar4;
        *(undefined8 *)(lVar20 + 0x68) = uVar6;
        *(undefined8 *)(lVar20 + 0x70) = uVar7;
        uVar19 = *(uint *)(lVar20 + 0x58);
        uVar8 = 0;
        if (uVar19 + 1 <= uVar18) {
          uVar19 = uVar19 + 0x1001;
          do {
            if (((ulonglong)uVar19 + 0xffffffff021 & 0xffffffff000) == 0) {
              puVar9 = (uint *)(**(longlong **)(lVar20 + 0x30) + (ulonglong)(uVar19 - 0x1000) * 4 +
                               0x84);
            }
            else {
              puVar9 = (uint *)((ulonglong)((uVar19 - 0xfdf & 0xfff) << 2) +
                               (*(longlong **)(lVar20 + 0x30))
                               [(int)((ulonglong)uVar19 + 0xffffffff021 >> 0xc)]);
            }
            uVar8 = FUN_1400283a0(param_1,(ulonglong)*puVar9);
          } while ((uVar8 == 0) && (uVar1 = uVar19 - 0xfff, uVar19 = uVar19 + 1, uVar1 <= uVar18));
          uVar19 = *(uint *)(lVar20 + 0x58);
        }
        if ((uVar18 != uVar19) && (uVar19 != 0)) {
          iVar14 = (int)((ulonglong)(uVar19 + 0x1000) + 0xffffffff021 >> 0xc);
          if ((iVar14 < *(int *)(lVar20 + 0x28)) &&
             (lVar21 = *(longlong *)(*(longlong *)(lVar20 + 0x30) + (longlong)iVar14 * 8),
             lVar21 != 0)) {
            lVar12 = 0x88;
            if (iVar14 != 0) {
              lVar12 = 0;
            }
          }
          else {
            uVar11 = FUN_140025900(lVar20,iVar14,local_68);
            if ((local_68[0] == 0) || ((int)uVar11 != 0)) goto LAB_1400274f1;
            lVar12 = 0x88;
            if (iVar14 != 0) {
              lVar12 = 0;
            }
            uVar19 = *(uint *)(lVar20 + 0x58);
            lVar21 = local_68[0];
          }
          lVar20 = 0;
          iVar17 = iVar14 * 0x1000 + -0x22;
          if (iVar14 == 0) {
            iVar17 = 0;
          }
          iVar17 = uVar19 - iVar17;
          do {
            if (iVar17 < (int)(uint)*(ushort *)(lVar21 + 0x4000 + lVar20 * 2)) {
              *(undefined2 *)(lVar21 + 0x4000 + lVar20 * 2) = 0;
            }
            if (iVar17 < (int)(uint)*(ushort *)(lVar21 + 0x4002 + lVar20 * 2)) {
              *(undefined2 *)(lVar21 + 0x4002 + lVar20 * 2) = 0;
            }
            lVar20 = lVar20 + 2;
          } while (lVar20 != 0x2000);
          lVar12 = lVar12 + (longlong)iVar17 * 4;
          FUN_1400d1de0((undefined1 (*) [16])(lVar21 + lVar12),0,(longlong)(0x4000 - (int)lVar12));
        }
      }
LAB_1400274f1:
      lVar20 = FUN_140028530(*(longlong **)(param_1 + 0x118));
      if (uVar8 != 0 || lVar20 == 0) {
        return (ulonglong)uVar8;
      }
      do {
        puVar9 = (uint *)(lVar20 + 0x30);
        lVar20 = *(longlong *)(lVar20 + 0x20);
        iVar14 = FUN_1400283a0(param_1,(ulonglong)*puVar9);
        if (lVar20 == 0) {
          return CONCAT44(extraout_var,iVar14);
        }
      } while (iVar14 == 0);
      return CONCAT44(extraout_var,iVar14);
    }
    lVar20 = *(longlong *)(param_1 + 0x60);
    local_44 = 1;
    local_50 = 0;
    puVar9 = (uint *)0x0;
LAB_140027259:
    *(undefined8 *)(param_1 + 0x60) = 0;
LAB_140027260:
    plVar15 = (longlong *)(param_1 + 0x60);
    do {
      if (lVar20 <= *plVar15) {
        uVar8 = 0;
        break;
      }
      local_70[0] = 0;
      uVar10 = FUN_1400281b0(param_1,0,lVar20,local_70,(uint *)&local_58);
      uVar8 = (uint)uVar10;
      uVar18 = local_70[0];
      if (local_70[0] == 0) {
        lVar21 = (ulonglong)*(uint *)(param_1 + 0xb8) + *(longlong *)(param_1 + 0x68);
        if (lVar21 == *(longlong *)(param_1 + 0x60)) {
          uVar11 = lVar20 - lVar21;
          uVar16 = *(longlong *)(param_1 + 0xc0) + 8;
          if ((uVar11 | uVar16) >> 0x20 == 0) {
            uVar18 = (uint)((uVar11 & 0xffffffff) / (uVar16 & 0xffffffff));
          }
          else {
            uVar18 = (uint)((longlong)uVar11 / (longlong)uVar16);
          }
          goto joined_r0x000140027349;
        }
      }
      else {
joined_r0x000140027349:
        if ((uVar8 == 0) && (uVar18 != 0)) {
          uVar19 = 1;
          while (*plVar15 < lVar20) {
            uVar8 = FUN_140027e40(param_1,plVar15,puVar9,1,1);
            if ((uVar8 != 0) || (bVar22 = uVar18 <= uVar19, uVar19 = uVar19 + 1, bVar22))
            goto LAB_140027268;
          }
          uVar8 = 0;
        }
      }
LAB_140027268:
    } while (uVar8 == 0);
    if ((char)local_44 != '\0') goto LAB_14002763d;
  }
  else {
    lVar21 = (longlong)iVar14 * 0x38 + *(longlong *)(param_1 + 0x78);
    if (lVar21 + -0x38 == 0) goto LAB_14002711c;
    uVar8 = *(uint *)(lVar21 + -0x20);
    puVar9 = (uint *)FUN_140002c10(0x200);
    if (puVar9 == (uint *)0x0) {
      return 7;
    }
    local_44 = 0;
    local_50 = lVar21 + -0x38;
    FUN_1400d1de0((undefined1 (*) [16])(puVar9 + 1),0,0x1fc);
    *puVar9 = uVar8;
    *(undefined4 *)(param_1 + 0x20) = *(undefined4 *)(lVar21 + -0x20);
    *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
    plVar15 = (longlong *)(param_1 + 0x60);
    lVar20 = *(longlong *)(param_1 + 0x60);
    if (*(longlong *)(param_1 + 0x120) != 0) goto LAB_140027259;
    lVar12 = *(longlong *)(lVar21 + -0x30);
    if (*(longlong *)(lVar21 + -0x30) == 0) {
      lVar12 = lVar20;
    }
    *plVar15 = *(longlong *)(lVar21 + -0x38);
    do {
      if (lVar12 <= *plVar15) {
        local_44 = 0;
        goto LAB_140027260;
      }
      uVar8 = FUN_140027e40(param_1,plVar15,puVar9,1,1);
    } while (uVar8 == 0);
  }
  uVar18 = *(uint *)(local_50 + 0x1c);
  local_58 = (*(longlong *)(param_1 + 0xc0) + 4) * (ulonglong)uVar18;
  lVar21 = *(longlong *)(param_1 + 0x120);
  if (lVar21 == 0) {
    if (uVar8 != 0) goto LAB_14002763d;
  }
  else {
    if (*(int *)(local_50 + 0x30) == *(int *)(lVar21 + 0x88)) {
      uVar8 = *(uint *)(local_50 + 0x24);
    }
    else {
      *(undefined4 *)(local_50 + 0x24) = 0;
      *(undefined4 *)(local_50 + 0x30) = *(undefined4 *)(lVar21 + 0x88);
      uVar8 = 0;
    }
    if (uVar8 < *(uint *)(lVar21 + 0x58)) {
      *(uint *)(lVar21 + 0x58) = uVar8;
      *(undefined4 *)(lVar21 + 0x60) = *(undefined4 *)(local_50 + 0x28);
      *(undefined4 *)(lVar21 + 100) = *(undefined4 *)(local_50 + 0x2c);
      if (uVar8 != 0) {
        iVar14 = (int)((ulonglong)(uVar8 + 0x1000) + 0xffffffff021 >> 0xc);
        if ((iVar14 < *(int *)(lVar21 + 0x28)) &&
           (lVar12 = *(longlong *)(*(longlong *)(lVar21 + 0x30) + (longlong)iVar14 * 8), lVar12 != 0
           )) {
          lVar13 = 0x88;
          if (iVar14 != 0) {
            lVar13 = 0;
          }
        }
        else {
          uVar11 = FUN_140025900(lVar21,iVar14,local_68);
          if ((local_68[0] == 0) || ((int)uVar11 != 0)) goto LAB_1400275f9;
          lVar13 = 0x88;
          if (iVar14 != 0) {
            lVar13 = 0;
          }
          uVar8 = *(uint *)(lVar21 + 0x58);
          lVar12 = local_68[0];
        }
        iVar17 = iVar14 * 0x1000 + -0x22;
        lVar21 = 0;
        if (iVar14 == 0) {
          iVar17 = 0;
        }
        iVar17 = uVar8 - iVar17;
        do {
          if (iVar17 < (int)(uint)*(ushort *)(lVar12 + 0x4000 + lVar21 * 2)) {
            *(undefined2 *)(lVar12 + 0x4000 + lVar21 * 2) = 0;
          }
          if (iVar17 < (int)(uint)*(ushort *)(lVar12 + 0x4002 + lVar21 * 2)) {
            *(undefined2 *)(lVar12 + 0x4002 + lVar21 * 2) = 0;
          }
          lVar21 = lVar21 + 2;
        } while (lVar21 != 0x2000);
        lVar13 = lVar13 + (longlong)iVar17 * 4;
        FUN_1400d1de0((undefined1 (*) [16])(lVar12 + lVar13),0,(longlong)(0x4000 - (int)lVar13));
      }
LAB_1400275f9:
      uVar18 = *(uint *)(local_50 + 0x1c);
    }
  }
  uVar18 = uVar18 - 1;
  do {
    uVar8 = 0;
    uVar18 = uVar18 + 1;
    if (*(uint *)(param_1 + 0x3c) <= uVar18) break;
    uVar8 = FUN_140027e40(param_1,&local_58,puVar9,0,1);
  } while (uVar8 == 0);
LAB_14002763d:
  uVar11 = (ulonglong)uVar8;
  FUN_140027dd0((longlong)puVar9);
  if (uVar8 == 0) {
    *(longlong *)(param_1 + 0x60) = lVar20;
    uVar11 = 0;
  }
  return uVar11;
}

