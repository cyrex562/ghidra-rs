
longlong FUN_1400411c0(longlong param_1,undefined8 *param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  longlong *plVar2;
  undefined8 uVar3;
  longlong lVar4;
  undefined8 *puVar5;
  
  plVar1 = *(longlong **)(param_1 + 0x1330);
  lVar4 = plVar1[1];
  plVar2 = plVar1;
  if (lVar4 - 0xfb0U < 0xfffffffffffff010) {
    uVar3 = 0x1000;
    puVar5 = param_2;
    plVar2 = malloc(0x1000);
    if (plVar2 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar3,puVar5,param_3,param_4);
    }
    *plVar2 = (longlong)plVar1;
    plVar2[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar2;
    lVar4 = 0;
  }
  plVar2[1] = lVar4 + 0x40;
  uVar3 = *param_2;
  *(undefined2 *)((longlong)plVar2 + lVar4 + 0x18) = 0x403c;
  *(byte *)((longlong)plVar2 + lVar4 + 0x1a) = *(byte *)((longlong)plVar2 + lVar4 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar2 + lVar4 + 0x10) = &PTR_FUN_140061e08;
  *(char **)((longlong)plVar2 + lVar4 + 0x20) = "sizeof... ";
  *(undefined8 *)((longlong)plVar2 + lVar4 + 0x28) = 10;
  *(undefined8 *)((longlong)plVar2 + lVar4 + 0x30) = uVar3;
  puVar5 = (undefined8 *)((longlong)plVar2 + lVar4 + 0x38);
  *puVar5 = 0;
  puVar5[1] = 0;
  return (longlong)plVar2 + lVar4 + 0x10;
}

