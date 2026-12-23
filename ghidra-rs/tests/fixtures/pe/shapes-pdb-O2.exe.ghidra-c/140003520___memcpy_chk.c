
uchar * __cdecl __memcpy_chk(uchar *param_1,uchar *param_2,ulong64 param_3,ulong64 param_4)

{
  code *pcVar1;
  undefined8 uVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)invalidInstructionException();
    (*pcVar1)();
  }
  if (param_3 < 0x10) {
    if (3 < param_3) {
      uVar7 = (ulonglong)((uint)(param_3 >> 1) & 4);
      lVar4 = (param_3 - 4) - uVar7;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar7) = *(undefined4 *)(param_2 + uVar7);
      *(undefined4 *)(param_1 + lVar4) = *(undefined4 *)(param_2 + lVar4);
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
    uVar7 = (ulonglong)((uint)(param_3 >> 1) & 0x10);
    lVar4 = (param_3 - 0x10) - uVar7;
    uVar2 = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = *(undefined8 *)param_2;
    *(undefined8 *)(param_1 + 8) = uVar2;
    uVar2 = *(undefined8 *)(param_2 + uVar7 + 8);
    *(undefined8 *)(param_1 + uVar7) = *(undefined8 *)(param_2 + uVar7);
    *(undefined8 *)(param_1 + uVar7 + 8) = uVar2;
    uVar2 = *(undefined8 *)(param_2 + lVar4 + 8);
    *(undefined8 *)(param_1 + lVar4) = *(undefined8 *)(param_2 + lVar4);
    *(undefined8 *)(param_1 + lVar4 + 8) = uVar2;
  }
  else {
    uVar2 = *(undefined8 *)(param_2 + 8);
    *(undefined8 *)param_1 = *(undefined8 *)param_2;
    *(undefined8 *)(param_1 + 8) = uVar2;
    uVar7 = (ulonglong)((uint)param_2 & 0xf);
    uVar5 = (uVar7 + param_3) - 0x10 >> 4;
    if (uVar5 - 1 < 3) {
      uVar6 = 0;
    }
    else {
      uVar6 = 0;
      lVar4 = -uVar7;
      do {
        lVar3 = lVar4 + 0x40;
        uVar2 = *(undefined8 *)(param_2 + lVar4 + 0x10 + 8);
        *(undefined8 *)(param_1 + lVar4 + 0x10) = *(undefined8 *)(param_2 + lVar4 + 0x10);
        *(undefined8 *)(param_1 + lVar4 + 0x10 + 8) = uVar2;
        uVar2 = *(undefined8 *)(param_2 + lVar4 + 0x20 + 8);
        *(undefined8 *)(param_1 + lVar4 + 0x20) = *(undefined8 *)(param_2 + lVar4 + 0x20);
        *(undefined8 *)(param_1 + lVar4 + 0x20 + 8) = uVar2;
        uVar2 = *(undefined8 *)(param_2 + lVar4 + 0x30 + 8);
        *(undefined8 *)(param_1 + lVar4 + 0x30) = *(undefined8 *)(param_2 + lVar4 + 0x30);
        *(undefined8 *)(param_1 + lVar4 + 0x30 + 8) = uVar2;
        uVar2 = *(undefined8 *)(param_2 + lVar3 + 8);
        *(undefined8 *)(param_1 + lVar3) = *(undefined8 *)(param_2 + lVar3);
        *(undefined8 *)(param_1 + lVar3 + 8) = uVar2;
        uVar6 = uVar6 + 4;
        lVar4 = lVar3;
      } while ((uVar5 & 0xfffffffffffffffc) != uVar6);
      if ((uVar5 & 3) == 0) goto LAB_140003683;
    }
    lVar4 = uVar6 * 0x10 - uVar7;
    uVar7 = 0;
    do {
      uVar2 = *(undefined8 *)(param_2 + uVar7 + lVar4 + 0x10 + 8);
      *(undefined8 *)(param_1 + uVar7 + lVar4 + 0x10) =
           *(undefined8 *)(param_2 + uVar7 + lVar4 + 0x10);
      *(undefined8 *)(param_1 + uVar7 + lVar4 + 0x10 + 8) = uVar2;
      uVar7 = uVar7 + 0x10;
    } while (((uint)uVar5 & 3) << 4 != uVar7);
  }
LAB_140003683:
  uVar2 = *(undefined8 *)(param_2 + (param_3 - 0x10) + 8);
  *(undefined8 *)(param_1 + (param_3 - 0x10)) = *(undefined8 *)(param_2 + (param_3 - 0x10));
  *(undefined8 *)(param_1 + (param_3 - 0x10) + 8) = uVar2;
  return param_1;
}

