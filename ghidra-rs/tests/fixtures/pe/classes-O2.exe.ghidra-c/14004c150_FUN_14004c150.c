
longlong FUN_14004c150(longlong param_1,undefined8 *param_2,undefined1 *param_3,undefined8 param_4)

{
  undefined1 uVar1;
  longlong *plVar2;
  longlong *plVar3;
  undefined8 uVar4;
  longlong lVar5;
  undefined8 *puVar6;
  undefined1 *puVar7;
  
  plVar2 = *(longlong **)(param_1 + 0x1330);
  lVar5 = plVar2[1];
  plVar3 = plVar2;
  if (lVar5 - 0xfd0U < 0xfffffffffffff010) {
    uVar4 = 0x1000;
    puVar6 = param_2;
    puVar7 = param_3;
    plVar3 = malloc(0x1000);
    if (plVar3 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar4,puVar6,puVar7,param_4);
    }
    *plVar3 = (longlong)plVar2;
    plVar3[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar3;
    lVar5 = 0;
  }
  plVar3[1] = lVar5 + 0x20;
  uVar4 = *param_2;
  uVar1 = *param_3;
  *(undefined2 *)((longlong)plVar3 + lVar5 + 0x18) = 0x4020;
  *(byte *)((longlong)plVar3 + lVar5 + 0x1a) = *(byte *)((longlong)plVar3 + lVar5 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar3 + lVar5 + 0x10) = &PTR_FUN_140064ea8;
  *(undefined8 *)((longlong)plVar3 + lVar5 + 0x20) = uVar4;
  *(undefined1 *)((longlong)plVar3 + lVar5 + 0x28) = uVar1;
  return (longlong)plVar3 + lVar5 + 0x10;
}

