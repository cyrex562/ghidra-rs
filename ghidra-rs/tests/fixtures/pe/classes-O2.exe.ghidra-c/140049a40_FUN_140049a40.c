
longlong FUN_140049a40(longlong param_1,undefined8 *param_2,undefined1 *param_3,undefined4 *param_4)

{
  undefined1 uVar1;
  undefined4 uVar2;
  longlong *plVar3;
  longlong *plVar4;
  undefined8 uVar5;
  longlong lVar6;
  undefined8 *puVar7;
  undefined1 *puVar8;
  undefined4 *puVar9;
  
  plVar3 = *(longlong **)(param_1 + 0x1330);
  lVar6 = plVar3[1];
  plVar4 = plVar3;
  if (lVar6 - 0xfd0U < 0xfffffffffffff010) {
    uVar5 = 0x1000;
    puVar7 = param_2;
    puVar8 = param_3;
    puVar9 = param_4;
    plVar4 = malloc(0x1000);
    if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar5,puVar7,puVar8,puVar9);
    }
    *plVar4 = (longlong)plVar3;
    plVar4[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar4;
    lVar6 = 0;
  }
  plVar4[1] = lVar6 + 0x20;
  uVar5 = *param_2;
  uVar1 = *param_3;
  uVar2 = *param_4;
  *(undefined2 *)((longlong)plVar4 + lVar6 + 0x18) = 0x4031;
  *(byte *)((longlong)plVar4 + lVar6 + 0x1a) = *(byte *)((longlong)plVar4 + lVar6 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar4 + lVar6 + 0x10) = &PTR_FUN_140063c58;
  *(undefined8 *)((longlong)plVar4 + lVar6 + 0x20) = uVar5;
  *(undefined1 *)((longlong)plVar4 + lVar6 + 0x28) = uVar1;
  *(undefined4 *)((longlong)plVar4 + lVar6 + 0x2c) = uVar2;
  return (longlong)plVar4 + lVar6 + 0x10;
}

