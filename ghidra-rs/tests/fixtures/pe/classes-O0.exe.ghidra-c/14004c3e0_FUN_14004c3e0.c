
longlong FUN_14004c3e0(longlong param_1,longlong *param_2,undefined8 param_3,undefined8 param_4)

{
  undefined4 uVar1;
  longlong *plVar2;
  longlong *plVar3;
  undefined8 uVar4;
  longlong lVar5;
  longlong *plVar6;
  
  plVar2 = *(longlong **)(param_1 + 0x1330);
  lVar5 = plVar2[1];
  plVar3 = plVar2;
  if (lVar5 - 0xfe0U < 0xfffffffffffff010) {
    uVar4 = 0x1000;
    plVar6 = param_2;
    plVar3 = malloc(0x1000);
    if (plVar3 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar4,plVar6,param_3,param_4);
    }
    *plVar3 = (longlong)plVar2;
    plVar3[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar3;
    lVar5 = 0;
  }
  plVar3[1] = lVar5 + 0x10;
  uVar1 = *(undefined4 *)(*param_2 + 0xc);
  *(undefined2 *)(lVar5 + 0x18 + (longlong)plVar3) = 0x402f;
  *(byte *)(lVar5 + 0x1a + (longlong)plVar3) = *(byte *)(lVar5 + 0x1a + (longlong)plVar3) & 0xf0 | 5
  ;
  *(undefined ***)(lVar5 + 0x10 + (longlong)plVar3) = &PTR_FUN_140066a70;
  *(undefined4 *)(lVar5 + 0x1c + (longlong)plVar3) = uVar1;
  return (longlong)plVar3 + lVar5 + 0x10;
}

