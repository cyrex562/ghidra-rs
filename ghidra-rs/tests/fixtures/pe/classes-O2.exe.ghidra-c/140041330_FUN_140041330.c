
longlong FUN_140041330(longlong param_1,undefined8 *param_2,undefined8 *param_3,undefined8 param_4)

{
  longlong *plVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  longlong *plVar4;
  undefined8 uVar5;
  longlong lVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  
  plVar1 = *(longlong **)(param_1 + 0x1330);
  lVar6 = plVar1[1];
  plVar4 = plVar1;
  if (lVar6 - 0xfc0U < 0xfffffffffffff010) {
    uVar5 = 0x1000;
    puVar7 = param_2;
    puVar8 = param_3;
    plVar4 = malloc(0x1000);
    if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar5,puVar7,puVar8,param_4);
    }
    *plVar4 = (longlong)plVar1;
    plVar4[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar4;
    lVar6 = 0;
  }
  plVar4[1] = lVar6 + 0x30;
  uVar5 = *param_2;
  uVar2 = *param_3;
  uVar3 = param_3[1];
  *(undefined2 *)((longlong)plVar4 + lVar6 + 0x18) = 0x4046;
  *(byte *)((longlong)plVar4 + lVar6 + 0x1a) = *(byte *)((longlong)plVar4 + lVar6 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar4 + lVar6 + 0x10) = &PTR_FUN_140062e68;
  *(undefined8 *)((longlong)plVar4 + lVar6 + 0x20) = uVar5;
  puVar7 = (undefined8 *)((longlong)plVar4 + lVar6 + 0x28);
  *puVar7 = uVar2;
  puVar7[1] = uVar3;
  return (longlong)plVar4 + lVar6 + 0x10;
}

