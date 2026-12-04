
longlong FUN_14004e810(longlong param_1,undefined8 *param_2,longlong *param_3,undefined8 param_4)

{
  byte bVar1;
  longlong *plVar2;
  longlong lVar3;
  longlong *plVar4;
  undefined8 uVar5;
  longlong lVar6;
  undefined8 *puVar7;
  longlong *plVar8;
  
  plVar2 = *(longlong **)(param_1 + 0x1330);
  lVar6 = plVar2[1];
  plVar4 = plVar2;
  if (lVar6 - 0xfd0U < 0xfffffffffffff010) {
    uVar5 = 0x1000;
    puVar7 = param_2;
    plVar8 = param_3;
    plVar4 = malloc(0x1000);
    if (plVar4 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar5,puVar7,plVar8,param_4);
    }
    *plVar4 = (longlong)plVar2;
    plVar4[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar4;
    lVar6 = 0;
  }
  plVar4[1] = lVar6 + 0x20;
  uVar5 = *param_2;
  lVar3 = *param_3;
  bVar1 = *(byte *)(lVar3 + 9);
  *(undefined1 *)((longlong)plVar4 + lVar6 + 0x18) = 0xe;
  *(byte *)((longlong)plVar4 + lVar6 + 0x19) = bVar1 & 0xc0;
  *(byte *)((longlong)plVar4 + lVar6 + 0x1a) = *(byte *)((longlong)plVar4 + lVar6 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar4 + lVar6 + 0x10) = &PTR_FUN_140065248;
  *(undefined8 *)((longlong)plVar4 + lVar6 + 0x20) = uVar5;
  *(longlong *)((longlong)plVar4 + lVar6 + 0x28) = lVar3;
  return (longlong)plVar4 + lVar6 + 0x10;
}

