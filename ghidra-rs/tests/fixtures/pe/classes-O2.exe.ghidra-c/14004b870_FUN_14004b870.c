
longlong FUN_14004b870(longlong param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  longlong *plVar2;
  undefined8 uVar3;
  longlong lVar4;
  
  plVar1 = *(longlong **)(param_1 + 0x1330);
  lVar4 = plVar1[1];
  plVar2 = plVar1;
  if (lVar4 - 0xfd0U < 0xfffffffffffff010) {
    uVar3 = 0x1000;
    lVar4 = param_2;
    plVar2 = malloc(0x1000);
    if (plVar2 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar3,lVar4,param_3,param_4);
    }
    *plVar2 = (longlong)plVar1;
    plVar2[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar2;
    lVar4 = 0;
  }
  plVar2[1] = lVar4 + 0x20;
  uVar3 = FUN_14000f200(param_2);
  *(undefined2 *)((longlong)plVar2 + lVar4 + 0x18) = 0x4008;
  *(byte *)((longlong)plVar2 + lVar4 + 0x1a) = *(byte *)((longlong)plVar2 + lVar4 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar2 + lVar4 + 0x10) = &PTR_FUN_140060de0;
  *(longlong *)((longlong)plVar2 + lVar4 + 0x20) = param_2;
  *(undefined8 *)((longlong)plVar2 + lVar4 + 0x28) = uVar3;
  return (longlong)plVar2 + lVar4 + 0x10;
}

