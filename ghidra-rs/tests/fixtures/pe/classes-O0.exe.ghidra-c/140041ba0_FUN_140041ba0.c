
longlong FUN_140041ba0(longlong param_1,undefined8 *param_2,undefined8 *param_3,byte *param_4)

{
  byte bVar1;
  longlong *plVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  longlong *plVar5;
  undefined8 uVar6;
  longlong lVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  byte *pbVar10;
  
  plVar2 = *(longlong **)(param_1 + 0x1330);
  lVar7 = plVar2[1];
  plVar5 = plVar2;
  if (lVar7 - 0xfc0U < 0xfffffffffffff010) {
    uVar6 = 0x1000;
    puVar8 = param_2;
    puVar9 = param_3;
    pbVar10 = param_4;
    plVar5 = malloc(0x1000);
    if (plVar5 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar6,puVar8,puVar9,pbVar10);
    }
    *plVar5 = (longlong)plVar2;
    plVar5[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar5;
    lVar7 = 0;
  }
  plVar5[1] = lVar7 + 0x30;
  uVar6 = *param_2;
  uVar3 = *param_3;
  uVar4 = param_3[1];
  bVar1 = *param_4;
  *(undefined1 *)((longlong)plVar5 + lVar7 + 0x18) = 0x44;
  *(byte *)((longlong)plVar5 + lVar7 + 0x19) = bVar1 & 0x3f | 0x40;
  *(byte *)((longlong)plVar5 + lVar7 + 0x1a) = *(byte *)((longlong)plVar5 + lVar7 + 0x1a) & 0xf0 | 5
  ;
  *(undefined ***)((longlong)plVar5 + lVar7 + 0x10) = &PTR_FUN_140064c58;
  *(undefined8 *)((longlong)plVar5 + lVar7 + 0x20) = uVar6;
  puVar8 = (undefined8 *)((longlong)plVar5 + lVar7 + 0x28);
  *puVar8 = uVar3;
  puVar8[1] = uVar4;
  return (longlong)plVar5 + lVar7 + 0x10;
}

