
longlong FUN_14004b3a0(longlong *param_1,undefined8 param_2,longlong *param_3,longlong *param_4)

{
  byte bVar1;
  byte bVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong *plVar5;
  undefined1 **ppuVar6;
  longlong lVar7;
  longlong *plVar8;
  undefined8 uVar9;
  longlong lVar10;
  ulonglong uVar11;
  char *pcVar12;
  uint uVar13;
  char *pcVar14;
  char *pcVar15;
  char *pcVar16;
  char *pcVar17;
  longlong *plVar18;
  
  plVar5 = (longlong *)*param_1;
  plVar8 = (longlong *)param_1[1];
  uVar13 = 0;
  if (plVar5 != plVar8) {
    if ((char)*plVar5 == 'U') {
      plVar18 = (longlong *)((longlong)plVar5 + 1);
      *param_1 = (longlong)plVar18;
      if (plVar8 == plVar18) {
        return 0;
      }
      if ((byte)(*(char *)plVar18 - 0x3aU) < 0xf6) {
        return 0;
      }
      uVar3 = 0;
      pcVar17 = (char *)0x0;
      do {
        pcVar16 = pcVar17;
        uVar11 = uVar3;
        plVar18 = (longlong *)((longlong)plVar5 + uVar11 + 2);
        *param_1 = (longlong)plVar18;
        param_3 = (longlong *)(longlong)*(char *)((longlong)plVar5 + uVar11 + 1);
        pcVar17 = (char *)((longlong)param_3 + (longlong)pcVar16 * 10 + -0x30);
        if (plVar18 == plVar8) break;
        uVar3 = uVar11 + 1;
      } while ((byte)((char)*plVar18 - 0x30U) < 10);
      if ((char *)((longlong)plVar8 + (-uVar11 - (longlong)plVar5) + -2) < pcVar17) {
        return 0;
      }
      param_4 = (longlong *)
                ((longlong)plVar5 + (longlong)param_3 + uVar11 + (longlong)pcVar16 * 10 + -0x2e);
      *param_1 = (longlong)param_4;
      if (pcVar17 == (char *)0x0) {
        return 0;
      }
      if (((char *)0x8 < pcVar17) &&
         (*(char *)((longlong)plVar5 + uVar11 + 10) == 'o' && *plVar18 == 0x746f7270636a626f)) {
        pcVar14 = (char *)((longlong)plVar5 + uVar11 + 0xb);
        *param_1 = (longlong)pcVar14;
        pcVar12 = (char *)((longlong)plVar5 +
                          (longlong)param_3 + uVar11 + (longlong)pcVar16 * 10 + -0x2e);
        param_1[1] = (longlong)pcVar12;
        if ((pcVar17 != (char *)0x9) && (0xf5 < (byte)(*pcVar14 - 0x3aU))) {
          lVar4 = (longlong)param_3 + (longlong)pcVar16 * 10 + -0x3a;
          pcVar14 = (char *)0x0;
          pcVar17 = (char *)((longlong)plVar5 + uVar11 + 0xc);
          do {
            pcVar15 = pcVar17;
            *param_1 = (longlong)pcVar15;
            pcVar14 = (char *)((longlong)pcVar15[-1] + (longlong)pcVar14 * 10 + -0x30);
            if (lVar4 == 0) goto LAB_14004b6d4;
            lVar4 = lVar4 + -1;
            pcVar17 = pcVar15 + 1;
          } while ((byte)(*pcVar15 - 0x30U) < 10);
          pcVar12 = pcVar15;
LAB_14004b6d4:
          if (pcVar14 <=
              (char *)((longlong)plVar5 +
                      (longlong)param_3 +
                      uVar11 + ((longlong)pcVar16 * 10 - (longlong)pcVar12) + -0x2e)) {
            param_1[1] = (longlong)plVar8;
            *param_1 = (longlong)param_4;
            if (pcVar14 == (char *)0x0) {
              return 0;
            }
            lVar4 = FUN_14004b3a0(param_1,uVar11,param_3,param_4);
            if (lVar4 == 0) {
              return 0;
            }
            plVar5 = (longlong *)param_1[0x266];
            lVar7 = plVar5[1];
            plVar8 = plVar5;
            if (lVar7 - 0xfc0U < 0xfffffffffffff010) {
              uVar9 = 0x1000;
              plVar8 = malloc(0x1000);
              if (plVar8 == (longlong *)0x0) goto LAB_14004b7a6;
              *plVar8 = (longlong)plVar5;
              plVar8[1] = 0;
              param_1[0x266] = (longlong)plVar8;
              lVar7 = 0;
            }
            plVar8[1] = lVar7 + 0x30;
            *(undefined2 *)((longlong)plVar8 + lVar7 + 0x18) = 0x400b;
            *(byte *)((longlong)plVar8 + lVar7 + 0x1a) =
                 *(byte *)((longlong)plVar8 + lVar7 + 0x1a) & 0xf0 | 5;
            *(undefined ***)((longlong)plVar8 + lVar7 + 0x10) = &PTR_FUN_140064b40;
            *(longlong *)((longlong)plVar8 + lVar7 + 0x20) = lVar4;
            *(char **)((longlong)plVar8 + lVar7 + 0x28) = pcVar12;
            *(char **)((longlong)plVar8 + lVar7 + 0x30) = pcVar14;
            return (longlong)plVar8 + lVar7 + 0x10;
          }
        }
        param_1[1] = (longlong)plVar8;
        *param_1 = (longlong)param_4;
        return 0;
      }
      if ((param_4 == plVar8) || ((char)*param_4 != 'I')) {
        lVar4 = 0;
      }
      else {
        uVar11 = 0;
        lVar4 = FUN_14003c150(param_1,(longlong *)0x0,param_3,param_4);
        if (lVar4 == 0) {
          return 0;
        }
      }
      lVar7 = FUN_14004b3a0(param_1,uVar11,param_3,param_4);
      if (lVar7 == 0) {
        return 0;
      }
      plVar5 = (longlong *)param_1[0x266];
      lVar10 = plVar5[1];
      plVar8 = plVar5;
      if (0xfffffffffffff00f < lVar10 - 0xfc0U) {
LAB_14004b607:
        plVar8[1] = lVar10 + 0x30;
        *(undefined2 *)((longlong)plVar8 + lVar10 + 0x18) = 0x4002;
        *(byte *)((longlong)plVar8 + lVar10 + 0x1a) =
             *(byte *)((longlong)plVar8 + lVar10 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar8 + lVar10 + 0x10) = &PTR_FUN_140064bf0;
        *(longlong *)((longlong)plVar8 + lVar10 + 0x20) = lVar7;
        *(longlong **)((longlong)plVar8 + lVar10 + 0x28) = plVar18;
        *(char **)((longlong)plVar8 + lVar10 + 0x30) = pcVar17;
        *(longlong *)((longlong)plVar8 + lVar10 + 0x38) = lVar4;
        return (longlong)plVar8 + lVar10 + 0x10;
      }
      uVar9 = 0x1000;
      plVar8 = malloc(0x1000);
      if (plVar8 != (longlong *)0x0) {
        *plVar8 = (longlong)plVar5;
        plVar8[1] = 0;
        param_1[0x266] = (longlong)plVar8;
        lVar10 = 0;
        goto LAB_14004b607;
      }
      goto LAB_14004b7a6;
    }
    if ((char)*plVar5 == 'r') {
      plVar5 = (longlong *)((longlong)plVar5 + 1);
      *param_1 = (longlong)plVar5;
      uVar13 = 4;
    }
  }
  if ((plVar5 != plVar8) && ((char)*plVar5 == 'V')) {
    plVar5 = (longlong *)((longlong)plVar5 + 1);
    *param_1 = (longlong)plVar5;
    uVar13 = uVar13 | 2;
  }
  if ((plVar5 != plVar8) && ((char)*plVar5 == 'K')) {
    *param_1 = (longlong)((longlong)plVar5 + 1);
    uVar13 = uVar13 | 1;
  }
  ppuVar6 = FUN_1400383e0(param_1,param_2,param_3,(undefined1 **)param_4);
  if (ppuVar6 == (undefined1 **)0x0) {
    return 0;
  }
  if (uVar13 == 0) {
    return (longlong)ppuVar6;
  }
  plVar5 = (longlong *)param_1[0x266];
  lVar4 = plVar5[1];
  uVar11 = lVar4 - 0xfd0;
  plVar8 = plVar5;
  if (uVar11 < 0xfffffffffffff010) {
    uVar9 = 0x1000;
    plVar8 = malloc(0x1000);
    if (plVar8 == (longlong *)0x0) {
LAB_14004b7a6:
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar9,uVar11,param_3,param_4);
    }
    *plVar8 = (longlong)plVar5;
    plVar8[1] = 0;
    param_1[0x266] = (longlong)plVar8;
    lVar4 = 0;
  }
  plVar8[1] = lVar4 + 0x20;
  bVar1 = *(byte *)((longlong)ppuVar6 + 9);
  bVar2 = *(byte *)((longlong)ppuVar6 + 10);
  *(undefined1 *)((longlong)plVar8 + lVar4 + 0x18) = 3;
  *(byte *)((longlong)plVar8 + lVar4 + 0x19) = bVar1 & 0xc0;
  *(byte *)((longlong)plVar8 + lVar4 + 0x1a) =
       bVar2 & 0xf | *(byte *)((longlong)plVar8 + lVar4 + 0x1a) & 0xf0;
  *(undefined ***)((longlong)plVar8 + lVar4 + 0x10) = &PTR_FUN_140064ca0;
  *(uint *)((longlong)plVar8 + lVar4 + 0x1c) = uVar13;
  *(undefined1 ***)((longlong)plVar8 + lVar4 + 0x20) = ppuVar6;
  return (longlong)plVar8 + lVar4 + 0x10;
}

