
longlong FUN_14003ad70(longlong param_1,longlong param_2,undefined8 *param_3,undefined8 param_4)

{
  longlong *plVar1;
  longlong *plVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  longlong lVar5;
  undefined8 *puVar6;
  
  plVar1 = *(longlong **)(param_1 + 0x1330);
  lVar5 = plVar1[1];
  plVar2 = plVar1;
  if (lVar5 - 0xfc0U < 0xfffffffffffff010) {
    uVar4 = 0x1000;
    lVar5 = param_2;
    puVar6 = param_3;
    plVar2 = malloc(0x1000);
    if (plVar2 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar4,lVar5,puVar6,param_4);
    }
    *plVar2 = (longlong)plVar1;
    plVar2[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar2;
    lVar5 = 0;
  }
  plVar2[1] = lVar5 + 0x30;
  uVar3 = FUN_140011c10(param_2);
  uVar4 = *param_3;
  *(undefined2 *)((longlong)plVar2 + lVar5 + 0x18) = 0x4015;
  *(byte *)((longlong)plVar2 + lVar5 + 0x1a) = *(byte *)((longlong)plVar2 + lVar5 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar2 + lVar5 + 0x10) = &PTR_FUN_140063c70;
  *(longlong *)((longlong)plVar2 + lVar5 + 0x20) = param_2;
  *(undefined8 *)((longlong)plVar2 + lVar5 + 0x28) = uVar3;
  *(undefined8 *)((longlong)plVar2 + lVar5 + 0x30) = uVar4;
  return (longlong)plVar2 + lVar5 + 0x10;
}

