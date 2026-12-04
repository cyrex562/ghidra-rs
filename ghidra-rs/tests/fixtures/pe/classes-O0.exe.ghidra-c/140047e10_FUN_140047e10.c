
longlong FUN_140047e10(longlong param_1,undefined8 *param_2,undefined8 *param_3,undefined8 *param_4,
                      undefined8 *param_5,undefined8 *param_6)

{
  longlong *plVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  longlong *plVar9;
  undefined8 uVar10;
  longlong lVar11;
  undefined8 *puVar12;
  undefined8 *puVar13;
  undefined8 *puVar14;
  
  plVar1 = *(longlong **)(param_1 + 0x1330);
  lVar11 = plVar1[1];
  plVar9 = plVar1;
  if (lVar11 - 4000U < 0xfffffffffffff010) {
    uVar10 = 0x1000;
    puVar12 = param_2;
    puVar13 = param_3;
    puVar14 = param_4;
    plVar9 = malloc(0x1000);
    if (plVar9 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar10,puVar12,puVar13,puVar14);
    }
    *plVar9 = (longlong)plVar1;
    plVar9[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar9;
    lVar11 = 0;
  }
  plVar9[1] = lVar11 + 0x50;
  uVar3 = *param_2;
  uVar4 = param_2[1];
  uVar10 = *param_3;
  uVar5 = *param_4;
  uVar6 = param_4[1];
  uVar2 = *param_5;
  uVar7 = *param_6;
  uVar8 = param_6[1];
  *(undefined2 *)((longlong)plVar9 + lVar11 + 0x18) = 0x4034;
  *(byte *)((longlong)plVar9 + lVar11 + 0x1a) =
       *(byte *)((longlong)plVar9 + lVar11 + 0x1a) & 0xf0 | 5;
  *(undefined ***)((longlong)plVar9 + lVar11 + 0x10) = &PTR_FUN_140065930;
  puVar12 = (undefined8 *)((longlong)plVar9 + lVar11 + 0x20);
  *puVar12 = uVar3;
  puVar12[1] = uVar4;
  *(undefined8 *)((longlong)plVar9 + lVar11 + 0x30) = uVar10;
  puVar12 = (undefined8 *)((longlong)plVar9 + lVar11 + 0x38);
  *puVar12 = uVar5;
  puVar12[1] = uVar6;
  *(undefined8 *)((longlong)plVar9 + lVar11 + 0x48) = uVar2;
  puVar12 = (undefined8 *)((longlong)plVar9 + lVar11 + 0x50);
  *puVar12 = uVar7;
  puVar12[1] = uVar8;
  return (longlong)plVar9 + lVar11 + 0x10;
}

