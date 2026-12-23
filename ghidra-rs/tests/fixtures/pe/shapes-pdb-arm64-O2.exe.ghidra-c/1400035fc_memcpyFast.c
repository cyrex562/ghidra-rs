
uchar * memcpyFast(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  undefined4 uVar1;
  uchar uVar2;
  ulonglong uVar3;
  uchar *puVar4;
  longlong lVar5;
  uchar *puVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  
  if (0xf < param_3) {
    if (param_3 < 0x40) {
      uVar7 = *(undefined8 *)param_2;
      lVar5 = param_3 - 0x10;
      uVar9 = *(undefined8 *)(param_2 + lVar5 + 8);
      uVar8 = *(undefined8 *)(param_2 + lVar5);
      uVar3 = param_3 >> 1 & 0x10;
      *(undefined8 *)(param_1 + 8) = *(undefined8 *)(param_2 + 8);
      *(undefined8 *)param_1 = uVar7;
      uVar7 = *(undefined8 *)(param_2 + uVar3);
      *(undefined8 *)(param_1 + uVar3 + 8) = *(undefined8 *)(param_2 + uVar3 + 8);
      *(undefined8 *)(param_1 + uVar3) = uVar7;
      uVar7 = *(undefined8 *)(param_2 + (lVar5 - uVar3));
      *(undefined8 *)(param_1 + (lVar5 - uVar3) + 8) =
           *(undefined8 *)(param_2 + (lVar5 - uVar3) + 8);
      *(undefined8 *)(param_1 + (lVar5 - uVar3)) = uVar7;
      *(undefined8 *)(param_1 + lVar5 + 8) = uVar9;
      *(undefined8 *)(param_1 + lVar5) = uVar8;
      return param_1;
    }
    uVar7 = *(undefined8 *)param_2;
    lVar5 = 0x10 - ((ulonglong)param_2 & 0xf);
    uVar3 = param_3 - lVar5 >> 4;
    *(undefined8 *)(param_1 + 8) = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = uVar7;
    puVar4 = param_1 + lVar5;
    puVar6 = param_2 + lVar5;
    do {
      uVar7 = *(undefined8 *)puVar6;
      uVar3 = uVar3 - 1;
      *(undefined8 *)(puVar4 + 8) = *(undefined8 *)(puVar6 + 8);
      *(undefined8 *)puVar4 = uVar7;
      puVar4 = puVar4 + 0x10;
      puVar6 = puVar6 + 0x10;
    } while (uVar3 != 0);
    uVar7 = *(undefined8 *)(param_2 + (param_3 - 0x10));
    *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) =
         *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
    *(undefined8 *)(param_1 + (param_3 - 0x10)) = uVar7;
    return param_1;
  }
  if (3 < param_3) {
    lVar5 = param_3 - 4;
    uVar3 = param_3 >> 1 & 4;
    *(undefined4 *)param_1 = *(undefined4 *)param_2;
    *(undefined4 *)(param_1 + uVar3) = *(undefined4 *)(param_2 + uVar3);
    uVar1 = *(undefined4 *)(param_2 + lVar5);
    *(undefined4 *)(param_1 + (lVar5 - uVar3)) = *(undefined4 *)(param_2 + (lVar5 - uVar3));
    *(undefined4 *)(param_1 + lVar5) = uVar1;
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

