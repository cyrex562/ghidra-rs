
longlong FUN_140040d00(longlong *param_1,longlong *param_2,ulonglong param_3,undefined1 **param_4)

{
  char *pcVar1;
  longlong *plVar2;
  undefined8 *puVar3;
  undefined8 uVar4;
  longlong lVar5;
  longlong *plVar6;
  undefined1 uVar7;
  longlong lVar8;
  char *pcVar9;
  char *pcVar10;
  char *pcVar11;
  ulonglong uVar12;
  undefined8 local_78;
  undefined8 uStack_70;
  longlong local_68;
  longlong local_60;
  char *local_58;
  longlong local_50;
  undefined1 **local_48;
  
  local_48 = FUN_1400383e0(param_1,param_2,param_3,param_4);
  if ((local_48 != (undefined1 **)0x0) && (local_60 = FUN_14003d870(param_1), local_60 != 0)) {
    pcVar9 = (char *)*param_1;
    pcVar1 = (char *)param_1[1];
    pcVar11 = pcVar9;
    if ((pcVar9 != pcVar1) && (*pcVar9 == 'n')) {
      pcVar11 = pcVar9 + 1;
      *param_1 = (longlong)pcVar11;
    }
    if ((pcVar1 == pcVar11) || (9 < (int)*pcVar11 - 0x30U)) {
      lVar8 = 0;
      pcVar9 = (char *)0x0;
    }
    else {
      do {
        if (9 < (int)*pcVar11 - 0x30U) {
          pcVar10 = pcVar11;
          goto LAB_140040da8;
        }
        pcVar10 = pcVar11 + 1;
        *param_1 = (longlong)pcVar10;
        pcVar11 = pcVar10;
      } while (pcVar10 != pcVar1);
      pcVar11 = pcVar1;
LAB_140040da8:
      lVar8 = (longlong)pcVar11 - (longlong)pcVar9;
      pcVar11 = pcVar10;
    }
    local_68 = param_1[3] - param_1[2];
    if (pcVar11 != pcVar1) {
      local_58 = pcVar9;
      local_50 = lVar8;
      while (*pcVar11 == '_') {
        pcVar11 = pcVar11 + 1;
        *param_1 = (longlong)pcVar11;
        if ((pcVar1 == pcVar11) || (9 < (int)*pcVar11 - 0x30U)) {
          pcVar11 = (char *)0x0;
          lVar8 = 0;
        }
        else {
          pcVar9 = pcVar11;
          do {
            if (9 < (int)*pcVar9 - 0x30U) goto LAB_140040e9c;
            pcVar9 = pcVar9 + 1;
            *param_1 = (longlong)pcVar9;
          } while (pcVar9 != pcVar1);
          pcVar9 = pcVar1;
LAB_140040e9c:
          lVar8 = (longlong)pcVar9 - (longlong)pcVar11;
        }
        plVar6 = (longlong *)param_1[0x266];
        lVar5 = plVar6[1];
        plVar2 = plVar6;
        if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
          uVar4 = 0x1000;
          plVar2 = malloc(0x1000);
          if (plVar2 == (longlong *)0x0) goto LAB_140041068;
          *plVar2 = (longlong)plVar6;
          plVar2[1] = 0;
          param_1[0x266] = (longlong)plVar2;
          lVar5 = 0;
        }
        plVar2[1] = lVar5 + 0x20;
        *(undefined2 *)((longlong)plVar2 + lVar5 + 0x18) = 0x4008;
        *(byte *)((longlong)plVar2 + lVar5 + 0x1a) =
             *(byte *)((longlong)plVar2 + lVar5 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar2 + lVar5 + 0x10) = &PTR_FUN_140060de0;
        *(char **)((longlong)plVar2 + lVar5 + 0x20) = pcVar11;
        *(longlong *)((longlong)plVar2 + lVar5 + 0x28) = lVar8;
        plVar6 = (longlong *)param_1[3];
        if (plVar6 == (longlong *)param_1[4]) {
          param_2 = (longlong *)param_1[2];
          uVar12 = (longlong)plVar6 - (longlong)param_2;
          plVar6 = (longlong *)(uVar12 * 2);
          if (param_2 == param_1 + 5) {
            puVar3 = malloc((size_t)plVar6);
            if (puVar3 == (undefined8 *)0x0) goto LAB_14004106d;
            param_3 = uVar12;
            FUN_14000ff70(puVar3,param_2,uVar12);
            param_1[2] = (longlong)puVar3;
          }
          else {
            puVar3 = realloc(param_2,(size_t)plVar6);
            param_1[2] = (longlong)puVar3;
            param_2 = plVar6;
            if (puVar3 == (undefined8 *)0x0) {
LAB_14004106d:
                    /* WARNING: Subroutine does not return */
              abort();
            }
          }
          plVar6 = (longlong *)((longlong)puVar3 + uVar12);
          param_1[4] = (longlong)(puVar3 + ((longlong)uVar12 >> 2));
        }
        param_1[3] = (longlong)(plVar6 + 1);
        *plVar6 = (longlong)plVar2 + lVar5 + 0x10;
        pcVar11 = (char *)*param_1;
        pcVar1 = (char *)param_1[1];
        if (pcVar11 == pcVar1) {
          return 0;
        }
      }
      lVar8 = local_50;
      pcVar9 = local_58;
    }
    if ((pcVar11 == pcVar1) || (*pcVar11 != 'p')) {
      uVar7 = 0;
    }
    else {
      pcVar11 = pcVar11 + 1;
      *param_1 = (longlong)pcVar11;
      uVar7 = 1;
    }
    if ((pcVar11 != pcVar1) && (*pcVar11 == 'E')) {
      param_3 = local_68 >> 3;
      *param_1 = (longlong)(pcVar11 + 1);
      param_2 = param_1;
      FUN_14003a920(&local_78,(longlong)param_1,param_3,param_4);
      plVar6 = (longlong *)param_1[0x266];
      lVar5 = plVar6[1];
      if (lVar5 - 4000U < 0xfffffffffffff010) {
        uVar4 = 0x1000;
        plVar2 = malloc(0x1000);
        if (plVar2 == (longlong *)0x0) {
LAB_140041068:
                    /* WARNING: Subroutine does not return */
          FUN_1400030f0(uVar4,param_2,param_3,param_4);
        }
        *plVar2 = (longlong)plVar6;
        plVar2[1] = 0;
        param_1[0x266] = (longlong)plVar2;
        lVar5 = 0;
        plVar6 = plVar2;
      }
      plVar6[1] = lVar5 + 0x50;
      *(undefined2 *)((longlong)plVar6 + lVar5 + 0x18) = 0x403b;
      *(byte *)((longlong)plVar6 + lVar5 + 0x1a) =
           *(byte *)((longlong)plVar6 + lVar5 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar6 + lVar5 + 0x10) = &PTR_FUN_1400632a8;
      *(undefined1 ***)((longlong)plVar6 + lVar5 + 0x20) = local_48;
      *(longlong *)((longlong)plVar6 + lVar5 + 0x28) = local_60;
      *(char **)((longlong)plVar6 + lVar5 + 0x30) = pcVar9;
      *(longlong *)((longlong)plVar6 + lVar5 + 0x38) = lVar8;
      puVar3 = (undefined8 *)((longlong)plVar6 + lVar5 + 0x40);
      *puVar3 = local_78;
      puVar3[1] = uStack_70;
      *(undefined1 *)((longlong)plVar6 + lVar5 + 0x50) = uVar7;
      return (longlong)plVar6 + lVar5 + 0x10;
    }
  }
  return 0;
}

