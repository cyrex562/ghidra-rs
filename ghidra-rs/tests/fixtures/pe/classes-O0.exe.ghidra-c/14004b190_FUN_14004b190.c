
undefined1 * FUN_14004b190(longlong *param_1,undefined8 param_2,char *param_3,char *param_4)

{
  longlong *plVar1;
  undefined1 *puVar2;
  undefined1 *puVar3;
  longlong lVar4;
  longlong *plVar5;
  short *psVar6;
  char *pcVar7;
  undefined8 uVar8;
  longlong lVar9;
  ulonglong uVar10;
  uint uVar11;
  
  psVar6 = (short *)*param_1;
  uVar10 = param_1[1] - (longlong)psVar6;
  if (uVar10 != 0) {
    uVar11 = (int)(char)*psVar6 - 0x30;
    param_3 = (char *)(ulonglong)uVar11;
    if (uVar11 < 10) {
      puVar2 = (undefined1 *)FUN_14004b0a0(param_1,uVar10,param_3,param_4);
      return puVar2;
    }
    if (1 < uVar10) {
      if (*psVar6 == 0x6e64) {
        psVar6 = psVar6 + 1;
        *param_1 = (longlong)psVar6;
        if (((short *)param_1[1] == psVar6) || (9 < (int)(char)*psVar6 - 0x30U)) {
          pcVar7 = FUN_14004af90(param_1,uVar10,param_3,param_4);
        }
        else {
          pcVar7 = (char *)FUN_14004b0a0(param_1,uVar10,param_3,param_4);
        }
        if (pcVar7 == (char *)0x0) {
          return (undefined1 *)0x0;
        }
        plVar1 = (longlong *)param_1[0x266];
        lVar4 = plVar1[1];
        uVar10 = lVar4 - 0xfd0;
        plVar5 = plVar1;
        if (0xfffffffffffff00f < uVar10) {
LAB_14004b346:
          plVar5[1] = lVar4 + 0x20;
          *(undefined2 *)((longlong)plVar5 + lVar4 + 0x18) = 0x4032;
          *(byte *)((longlong)plVar5 + lVar4 + 0x1a) =
               *(byte *)((longlong)plVar5 + lVar4 + 0x1a) & 0xf0 | 5;
          *(undefined ***)((longlong)plVar5 + lVar4 + 0x10) = &PTR_FUN_140066698;
          *(char **)((longlong)plVar5 + lVar4 + 0x20) = pcVar7;
          return (undefined1 *)((longlong)plVar5 + lVar4 + 0x10);
        }
        uVar8 = 0x1000;
        plVar5 = malloc(0x1000);
        if (plVar5 != (longlong *)0x0) {
          *plVar5 = (longlong)plVar1;
          plVar5[1] = 0;
          param_1[0x266] = (longlong)plVar5;
          lVar4 = 0;
          goto LAB_14004b346;
        }
        goto LAB_14004b389;
      }
      if (*psVar6 == 0x6e6f) {
        *param_1 = (longlong)(psVar6 + 1);
      }
    }
  }
  puVar3 = FUN_14004b490(param_1,(undefined1 *)0x0,param_3,param_4);
  puVar2 = (undefined1 *)0x0;
  if (puVar3 != (undefined1 *)0x0) {
    if (((char *)param_1[1] == (char *)*param_1) || (*(char *)*param_1 != 'I')) {
      puVar2 = puVar3;
    }
    else {
      lVar4 = FUN_14003eba0(param_1,(longlong *)0x0,(longlong *)param_3,(longlong *)param_4);
      puVar2 = (undefined1 *)0x0;
      if (lVar4 != 0) {
        plVar1 = (longlong *)param_1[0x266];
        lVar9 = plVar1[1];
        uVar10 = lVar9 - 0xfd0;
        plVar5 = plVar1;
        if (uVar10 < 0xfffffffffffff010) {
          uVar8 = 0x1000;
          plVar5 = malloc(0x1000);
          if (plVar5 == (longlong *)0x0) {
LAB_14004b389:
                    /* WARNING: Subroutine does not return */
            FUN_140005b00(uVar8,uVar10,param_3,param_4);
          }
          *plVar5 = (longlong)plVar1;
          plVar5[1] = 0;
          param_1[0x266] = (longlong)plVar5;
          lVar9 = 0;
        }
        plVar5[1] = lVar9 + 0x20;
        *(undefined2 *)((longlong)plVar5 + lVar9 + 0x18) = 0x402d;
        *(byte *)((longlong)plVar5 + lVar9 + 0x1a) =
             *(byte *)((longlong)plVar5 + lVar9 + 0x1a) & 0xf0 | 5;
        *(undefined ***)((longlong)plVar5 + lVar9 + 0x10) = &PTR_FUN_140067198;
        *(undefined1 **)((longlong)plVar5 + lVar9 + 0x20) = puVar3;
        *(longlong *)((longlong)plVar5 + lVar9 + 0x28) = lVar4;
        puVar2 = (undefined1 *)((longlong)plVar5 + lVar9 + 0x10);
      }
    }
  }
  return puVar2;
}

