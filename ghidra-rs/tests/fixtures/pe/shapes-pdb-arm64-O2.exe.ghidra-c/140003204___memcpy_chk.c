
uchar * __memcpy_chk(uchar *param_1,uchar *param_2,ulong64 param_3,ulong64 param_4)

{
  undefined4 uVar1;
  uchar uVar2;
  code *pcVar3;
  ulonglong uVar4;
  uchar *puVar5;
  longlong lVar6;
  uchar *puVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar3 = (code *)SoftwareBreakpoint(1,0x140003314);
    (*pcVar3)();
  }
  if (param_3 < 0x10) {
    if (3 < param_3) {
      lVar6 = param_3 - 4;
      uVar4 = param_3 >> 1 & 4;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar4) = *(undefined4 *)(param_2 + uVar4);
      uVar1 = *(undefined4 *)(param_2 + lVar6);
      *(undefined4 *)(param_1 + (lVar6 - uVar4)) = *(undefined4 *)(param_2 + (lVar6 - uVar4));
      *(undefined4 *)(param_1 + lVar6) = uVar1;
      return param_1;
    }
    if (param_3 != 0) {
      uVar2 = param_2[param_3 - 1];
      *param_1 = *param_2;
      param_1[param_3 >> 1] = param_2[param_3 >> 1];
      param_1[param_3 - 1] = uVar2;
    }
    return param_1;
  }
  if (param_3 < 0x40) {
    uVar8 = *(undefined8 *)param_2;
    lVar6 = param_3 - 0x10;
    uVar10 = *(undefined8 *)(param_2 + lVar6 + 8);
    uVar9 = *(undefined8 *)(param_2 + lVar6);
    uVar4 = param_3 >> 1 & 0x10;
    *(undefined8 *)(param_1 + 8) = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = uVar8;
    uVar8 = *(undefined8 *)(param_2 + uVar4);
    *(undefined8 *)(param_1 + uVar4 + 8) = *(undefined8 *)(param_2 + uVar4 + 8);
    *(undefined8 *)(param_1 + uVar4) = uVar8;
    uVar8 = *(undefined8 *)(param_2 + (lVar6 - uVar4));
    *(undefined8 *)(param_1 + (lVar6 - uVar4) + 8) = *(undefined8 *)(param_2 + (lVar6 - uVar4) + 8);
    *(undefined8 *)(param_1 + (lVar6 - uVar4)) = uVar8;
    *(undefined8 *)(param_1 + lVar6 + 8) = uVar10;
    *(undefined8 *)(param_1 + lVar6) = uVar9;
    return param_1;
  }
  uVar8 = *(undefined8 *)param_2;
  lVar6 = 0x10 - ((ulonglong)param_2 & 0xf);
  uVar4 = param_3 - lVar6 >> 4;
  *(undefined8 *)(param_1 + 8) = *(undefined8 *)(param_2 + 8);
  *(undefined8 *)param_1 = uVar8;
  puVar5 = param_1 + lVar6;
  puVar7 = param_2 + lVar6;
  do {
    uVar8 = *(undefined8 *)puVar7;
    uVar4 = uVar4 - 1;
    *(undefined8 *)(puVar5 + 8) = *(undefined8 *)(puVar7 + 8);
    *(undefined8 *)puVar5 = uVar8;
    puVar5 = puVar5 + 0x10;
    puVar7 = puVar7 + 0x10;
  } while (uVar4 != 0);
  uVar8 = *(undefined8 *)(param_2 + (param_3 - 0x10));
  *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
  *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar8;
  return param_1;
}

