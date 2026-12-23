
uchar * __cdecl memcpyFast(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  undefined8 uVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  if (param_3 < 0x10) {
    if (3 < param_3) {
      uVar6 = (ulonglong)((uint)(param_3 >> 1) & 4);
      lVar3 = (param_3 - 4) - uVar6;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar6) = *(undefined4 *)(param_2 + uVar6);
      *(undefined4 *)(param_1 + lVar3) = *(undefined4 *)(param_2 + lVar3);
      *(undefined4 *)(param_1 + (param_3 - 4)) = *(undefined4 *)(param_2 + (param_3 - 4));
      return param_1;
    }
    if (param_3 != 0) {
      *param_1 = *param_2;
      param_1[param_3 >> 1] = param_2[param_3 >> 1];
      param_1[param_3 - 1] = param_2[param_3 - 1];
    }
    return param_1;
  }
  if (param_3 < 0x40) {
    uVar6 = (ulonglong)((uint)(param_3 >> 1) & 0x10);
    lVar3 = (param_3 - 0x10) - uVar6;
    uVar1 = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = *(undefined8 *)param_2;
    *(undefined8 *)(param_1 + 8) = uVar1;
    uVar1 = *(undefined8 *)(param_2 + uVar6 + 8);
    *(undefined8 *)(param_1 + uVar6) = *(undefined8 *)(param_2 + uVar6);
    *(undefined8 *)(param_1 + uVar6 + 8) = uVar1;
    uVar1 = *(undefined8 *)(param_2 + lVar3 + 8);
    *(undefined8 *)(param_1 + lVar3) = *(undefined8 *)(param_2 + lVar3);
    *(undefined8 *)(param_1 + lVar3 + 8) = uVar1;
  }
  else {
    uVar1 = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = *(undefined8 *)param_2;
    *(undefined8 *)(param_1 + 8) = uVar1;
    uVar6 = (ulonglong)((uint)param_2 & 0xf);
    uVar4 = (uVar6 + param_3) - 0x10 >> 4;
    if (uVar4 - 1 < 3) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      lVar3 = -uVar6;
      do {
        lVar2 = lVar3 + 0x40;
        uVar1 = *(undefined8 *)(param_2 + lVar3 + 0x10 + 8);
        *(undefined8 *)(param_1 + lVar3 + 0x10) = *(undefined8 *)(param_2 + lVar3 + 0x10);
        *(undefined8 *)(param_1 + lVar3 + 0x10 + 8) = uVar1;
        uVar1 = *(undefined8 *)(param_2 + lVar3 + 0x20 + 8);
        *(undefined8 *)(param_1 + lVar3 + 0x20) = *(undefined8 *)(param_2 + lVar3 + 0x20);
        *(undefined8 *)(param_1 + lVar3 + 0x20 + 8) = uVar1;
        uVar1 = *(undefined8 *)(param_2 + lVar3 + 0x30 + 8);
        *(undefined8 *)(param_1 + lVar3 + 0x30) = *(undefined8 *)(param_2 + lVar3 + 0x30);
        *(undefined8 *)(param_1 + lVar3 + 0x30 + 8) = uVar1;
        uVar1 = *(undefined8 *)(param_2 + lVar2 + 8);
        *(undefined8 *)(param_1 + lVar2) = *(undefined8 *)(param_2 + lVar2);
        *(undefined8 *)(param_1 + lVar2 + 8) = uVar1;
        uVar5 = uVar5 + 4;
        lVar3 = lVar2;
      } while ((uVar4 & 0xfffffffffffffffc) != uVar5);
      if ((uVar4 & 3) == 0) goto LAB_140003c83;
    }
    lVar3 = uVar5 * 0x10 - uVar6;
    uVar6 = 0;
    do {
      uVar1 = *(undefined8 *)(param_2 + uVar6 + lVar3 + 0x10 + 8);
      *(undefined8 *)(param_1 + uVar6 + lVar3 + 0x10) =
           *(undefined8 *)(param_2 + uVar6 + lVar3 + 0x10);
      *(undefined8 *)(param_1 + uVar6 + lVar3 + 0x10 + 8) = uVar1;
      uVar6 = uVar6 + 0x10;
    } while (((uint)uVar4 & 3) << 4 != uVar6);
  }
LAB_140003c83:
  uVar1 = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
  *(undefined8 *)(param_1 + (param_3 - 0x10)) = *(undefined8 *)(param_2 + (param_3 - 0x10));
  *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = uVar1;
  return param_1;
}

