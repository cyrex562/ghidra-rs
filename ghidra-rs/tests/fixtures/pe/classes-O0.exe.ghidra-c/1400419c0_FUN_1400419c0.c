
longlong FUN_1400419c0(longlong param_1,undefined8 *param_2,undefined8 *param_3,undefined8 *param_4,
                      undefined1 *param_5,undefined1 *param_6,byte *param_7)

{
  undefined1 uVar1;
  undefined1 uVar2;
  byte bVar3;
  longlong *plVar4;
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
  
  plVar4 = *(longlong **)(param_1 + 0x1330);
  lVar11 = plVar4[1];
  plVar9 = plVar4;
  if (lVar11 - 0xfb0U < 0xfffffffffffff010) {
    uVar10 = 0x1000;
    puVar12 = param_2;
    puVar13 = param_3;
    puVar14 = param_4;
    plVar9 = malloc(0x1000);
    if (plVar9 == (longlong *)0x0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(uVar10,puVar12,puVar13,puVar14);
    }
    *plVar9 = (longlong)plVar4;
    plVar9[1] = 0;
    *(longlong **)(param_1 + 0x1330) = plVar9;
    lVar11 = 0;
  }
  plVar9[1] = lVar11 + 0x40;
  uVar5 = *param_2;
  uVar6 = param_2[1];
  uVar10 = *param_3;
  uVar7 = *param_4;
  uVar8 = param_4[1];
  uVar1 = *param_5;
  uVar2 = *param_6;
  bVar3 = *param_7;
  *(undefined1 *)((longlong)plVar9 + lVar11 + 0x18) = 0x40;
  *(byte *)((longlong)plVar9 + lVar11 + 0x19) = bVar3 & 0x3f | 0x40;
  *(byte *)((longlong)plVar9 + lVar11 + 0x1a) =
       *(byte *)((longlong)plVar9 + lVar11 + 0x1a) & 0xf0 | 5;
  *(undefined ***)((longlong)plVar9 + lVar11 + 0x10) = &PTR_FUN_140064a58;
  puVar12 = (undefined8 *)((longlong)plVar9 + lVar11 + 0x20);
  *puVar12 = uVar5;
  puVar12[1] = uVar6;
  *(undefined8 *)((longlong)plVar9 + lVar11 + 0x30) = uVar10;
  puVar12 = (undefined8 *)((longlong)plVar9 + lVar11 + 0x38);
  *puVar12 = uVar7;
  puVar12[1] = uVar8;
  *(undefined1 *)((longlong)plVar9 + lVar11 + 0x48) = uVar1;
  *(undefined1 *)((longlong)plVar9 + lVar11 + 0x49) = uVar2;
  return (longlong)plVar9 + lVar11 + 0x10;
}

