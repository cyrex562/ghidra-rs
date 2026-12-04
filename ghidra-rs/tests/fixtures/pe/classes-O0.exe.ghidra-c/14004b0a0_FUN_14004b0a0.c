
longlong FUN_14004b0a0(undefined8 *param_1,undefined8 param_2,longlong *param_3,longlong *param_4)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined8 uVar5;
  longlong lVar6;
  ulonglong uVar7;
  
  lVar2 = FUN_14003e5b0(param_1);
  if (lVar2 != 0) {
    if ((char *)param_1[1] == (char *)*param_1) {
      return lVar2;
    }
    if (*(char *)*param_1 != 'I') {
      return lVar2;
    }
    lVar3 = FUN_14003eba0(param_1,(longlong *)0x0,param_3,param_4);
    if (lVar3 != 0) {
      plVar1 = (longlong *)param_1[0x266];
      lVar6 = plVar1[1];
      uVar7 = lVar6 - 0xfd0;
      plVar4 = plVar1;
      if (uVar7 < 0xfffffffffffff010) {
        uVar5 = 0x1000;
        plVar4 = malloc(0x1000);
        if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
          FUN_140005b00(uVar5,uVar7,param_3,param_4);
        }
        *plVar4 = (longlong)plVar1;
        plVar4[1] = 0;
        param_1[0x266] = plVar4;
        lVar6 = 0;
      }
      plVar4[1] = lVar6 + 0x20;
      *(undefined2 *)((longlong)plVar4 + lVar6 + 0x18) = 0x402d;
      *(byte *)((longlong)plVar4 + lVar6 + 0x1a) =
           *(byte *)((longlong)plVar4 + lVar6 + 0x1a) & 0xf0 | 5;
      *(undefined ***)((longlong)plVar4 + lVar6 + 0x10) = &PTR_FUN_140067198;
      *(longlong *)((longlong)plVar4 + lVar6 + 0x20) = lVar2;
      *(longlong *)((longlong)plVar4 + lVar6 + 0x28) = lVar3;
      return (longlong)plVar4 + lVar6 + 0x10;
    }
  }
  return 0;
}

