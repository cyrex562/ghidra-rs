
longlong FUN_14004f210(longlong param_1,longlong *param_2,undefined4 *param_3,undefined8 param_4)

{
  byte bVar1;
  undefined4 uVar2;
  longlong *plVar3;
  longlong lVar4;
  longlong *plVar5;
  undefined8 uVar6;
  longlong lVar7;
  longlong *plVar8;
  undefined4 *puVar9;
  
  plVar3 = *(longlong **)(param_1 + 0x1330);
  lVar7 = plVar3[1];
  plVar5 = plVar3;
  if (lVar7 - 0xfd0U < 0xfffffffffffff010) {
    uVar6 = 0x1000;
    plVar8 = param_2;
    puVar9 = param_3;
    plVar5 = malloc(0x1000);
    if (plVar5 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar6,plVar8,puVar9,param_4);
    }
    *plVar5 = (longlong)plVar3;
    plVar5[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar5;
    lVar7 = 0;
  }
  plVar5[1] = lVar7 + 0x20;
  lVar4 = *param_2;
  uVar2 = *param_3;
  bVar1 = *(byte *)(lVar4 + 9);
  *(undefined1 *)((longlong)plVar5 + lVar7 + 0x18) = 0xd;
  *(byte *)((longlong)plVar5 + lVar7 + 0x19) = bVar1 & 0xc0;
  *(byte *)((longlong)plVar5 + lVar7 + 0x1a) = *(byte *)((longlong)plVar5 + lVar7 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar5 + lVar7 + 0x10) = &PTR_FUN_1400684e8;
  *(longlong *)((longlong)plVar5 + lVar7 + 0x20) = lVar4;
  *(undefined4 *)((longlong)plVar5 + lVar7 + 0x28) = uVar2;
  *(undefined1 *)((longlong)plVar5 + lVar7 + 0x2c) = 0;
  return (longlong)plVar5 + lVar7 + 0x10;
}

