
longlong FUN_14003f070(longlong param_1,undefined8 *param_2,undefined8 *param_3,undefined1 *param_4,
                      byte *param_5)

{
  undefined1 uVar1;
  byte bVar2;
  longlong *plVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  longlong *plVar6;
  undefined8 uVar7;
  longlong lVar8;
  undefined8 *puVar9;
  undefined8 *puVar10;
  undefined1 *puVar11;
  
  plVar3 = *(longlong **)(param_1 + 0x1330);
  lVar8 = plVar3[1];
  plVar6 = plVar3;
  if (lVar8 - 0xfc0U < 0xfffffffffffff010) {
    uVar7 = 0x1000;
    puVar9 = param_2;
    puVar10 = param_3;
    puVar11 = param_4;
    plVar6 = malloc(0x1000);
    if (plVar6 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400030f0(uVar7,puVar9,puVar10,puVar11);
    }
    *plVar6 = (longlong)plVar3;
    plVar6[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar6;
    lVar8 = 0;
  }
  plVar6[1] = lVar8 + 0x30;
  uVar7 = *param_2;
  uVar4 = *param_3;
  uVar5 = param_3[1];
  uVar1 = *param_4;
  bVar2 = *param_5;
  *(undefined1 *)((longlong)plVar6 + lVar8 + 0x18) = 0x3f;
  *(byte *)((longlong)plVar6 + lVar8 + 0x19) = bVar2 & 0x3f | 0x40;
  *(byte *)((longlong)plVar6 + lVar8 + 0x1a) = *(byte *)((longlong)plVar6 + lVar8 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar6 + lVar8 + 0x10) = &PTR_FUN_140061b50;
  *(undefined8 *)((longlong)plVar6 + lVar8 + 0x20) = uVar7;
  puVar9 = (undefined8 *)((longlong)plVar6 + lVar8 + 0x28);
  *puVar9 = uVar4;
  puVar9[1] = uVar5;
  *(undefined1 *)((longlong)plVar6 + lVar8 + 0x38) = uVar1;
  return (longlong)plVar6 + lVar8 + 0x10;
}

