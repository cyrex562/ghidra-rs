
undefined1 ** FUN_14003bff0(longlong *param_1,undefined1 *param_2,undefined1 *param_3)

{
  longlong *plVar1;
  short *psVar2;
  undefined1 **ppuVar3;
  longlong *plVar4;
  undefined8 uVar5;
  undefined1 *puVar6;
  undefined1 *puVar7;
  longlong lVar8;
  
  psVar2 = (short *)*param_1;
  if (((ulonglong)(param_1[1] - (longlong)psVar2) < 2) || (*psVar2 != 0x7453)) {
    puVar6 = (undefined1 *)0x0;
    if ((short *)param_1[1] != psVar2) goto LAB_14003c024;
  }
  else {
    *param_1 = (longlong)(psVar2 + 1);
    plVar1 = (longlong *)param_1[0x266];
    lVar8 = plVar1[1];
    plVar4 = plVar1;
    if (lVar8 - 0xfd0U < 0xfffffffffffff010) {
      uVar5 = 0x1000;
      puVar6 = param_2;
      puVar7 = param_3;
      plVar4 = malloc(0x1000);
      if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(uVar5,puVar6,puVar7,lVar8);
      }
      *plVar4 = (longlong)plVar1;
      plVar4[1] = 0;
      param_1[0x266] = (longlong)plVar4;
      lVar8 = 0;
    }
    plVar4[1] = lVar8 + 0x20;
    puVar6 = (undefined1 *)((longlong)plVar4 + lVar8 + 0x10);
    *(undefined2 *)((longlong)plVar4 + lVar8 + 0x18) = 0x4008;
    *(byte *)((longlong)plVar4 + lVar8 + 0x1a) =
         *(byte *)((longlong)plVar4 + lVar8 + 0x1a) & 0xf0 | 5;
    *(undefined ***)((longlong)plVar4 + lVar8 + 0x10) = &PTR_FUN_140060de0;
    *(undefined **)((longlong)plVar4 + lVar8 + 0x20) = &DAT_140060f1f;
    *(undefined8 *)((longlong)plVar4 + lVar8 + 0x28) = 3;
    psVar2 = (short *)*param_1;
    if ((short *)param_1[1] != psVar2) {
LAB_14003c024:
      if ((char)*psVar2 == 'S') {
        ppuVar3 = (undefined1 **)FUN_14003cc40(param_1);
        if (ppuVar3 == (undefined1 **)0x0) {
          return (undefined1 **)0x0;
        }
        if (*(char *)(ppuVar3 + 1) != '\x1b') {
          if (puVar6 == (undefined1 *)0x0) {
            *param_3 = 1;
            return ppuVar3;
          }
          return (undefined1 **)0x0;
        }
        goto LAB_14003c115;
      }
    }
  }
  ppuVar3 = (undefined1 **)0x0;
LAB_14003c115:
  ppuVar3 = (undefined1 **)FUN_14003cf00(param_1,param_2,puVar6,ppuVar3);
  return ppuVar3;
}

