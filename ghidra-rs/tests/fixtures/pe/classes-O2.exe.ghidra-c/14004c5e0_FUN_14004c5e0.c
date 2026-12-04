
undefined1 **
FUN_14004c5e0(longlong *param_1,undefined8 param_2,undefined8 param_3,undefined1 **param_4)

{
  short *psVar1;
  longlong *plVar2;
  undefined1 **ppuVar3;
  longlong *plVar4;
  undefined8 uVar5;
  longlong lVar6;
  ulonglong uVar7;
  undefined8 uVar8;
  undefined1 **ppuVar9;
  char *pcVar10;
  
  psVar1 = (short *)*param_1;
  if ((ulonglong)(param_1[1] - (longlong)psVar1) < 2) {
LAB_14004c601:
    ppuVar3 = FUN_140039d10(param_1,(undefined1 *)0x0,param_3,param_4);
    return ppuVar3;
  }
  if (*psVar1 == 0x7354) {
    pcVar10 = "struct";
    uVar8 = 6;
  }
  else if (*psVar1 == 0x7554) {
    pcVar10 = "union";
    uVar8 = 5;
  }
  else {
    if (*psVar1 != 0x6554) goto LAB_14004c601;
    pcVar10 = "enum";
    uVar8 = 4;
  }
  *param_1 = (longlong)(psVar1 + 1);
  ppuVar9 = (undefined1 **)0x0;
  ppuVar3 = FUN_140039d10(param_1,(undefined1 *)0x0,param_3,param_4);
  if (ppuVar3 != (undefined1 **)0x0) {
    plVar2 = (longlong *)param_1[0x266];
    lVar6 = plVar2[1];
    uVar7 = lVar6 - 0xfc0;
    plVar4 = plVar2;
    if (uVar7 < 0xfffffffffffff010) {
      uVar5 = 0x1000;
      plVar4 = malloc(0x1000);
      if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar5,uVar7,param_3,param_4);
      }
      *plVar4 = (longlong)plVar2;
      plVar4[1] = 0;
      param_1[0x266] = (longlong)plVar4;
      lVar6 = 0;
    }
    plVar4[1] = lVar6 + 0x30;
    ppuVar9 = (undefined1 **)((longlong)plVar4 + lVar6 + 0x10);
    *(undefined2 *)((longlong)plVar4 + lVar6 + 0x18) = 0x4006;
    *(byte *)((longlong)plVar4 + lVar6 + 0x1a) =
         *(byte *)((longlong)plVar4 + lVar6 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar4 + lVar6 + 0x10) = &PTR_FUN_140065318;
    *(char **)((longlong)plVar4 + lVar6 + 0x20) = pcVar10;
    *(undefined8 *)((longlong)plVar4 + lVar6 + 0x28) = uVar8;
    *(undefined1 ***)((longlong)plVar4 + lVar6 + 0x30) = ppuVar3;
  }
  return ppuVar9;
}

