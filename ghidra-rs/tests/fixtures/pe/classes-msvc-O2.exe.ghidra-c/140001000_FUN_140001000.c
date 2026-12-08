
undefined8 * FUN_140001000(undefined8 *param_1,void *param_2,void *param_3)

{
  ulonglong uVar1;
  code *pcVar2;
  ulonglong uVar3;
  longlong lVar4;
  void *_Dst;
  undefined8 *puVar5;
  ulonglong uVar6;
  undefined1 *puVar7;
  ulonglong _Size;
  undefined8 uStack_50;
  undefined1 auStack_48 [32];
  
  puVar7 = auStack_48;
  _Dst = (void *)0x0;
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = 0;
  param_1[3] = 0;
  if (param_2 == param_3) {
    param_1[3] = 0xf;
    *(undefined1 *)param_1 = 0;
    return param_1;
  }
  _Size = (longlong)param_3 - (longlong)param_2;
  if (0x7fffffffffffffff < _Size) {
    FUN_140001720();
    pcVar2 = (code *)swi(3);
    puVar5 = (undefined8 *)(*pcVar2)();
    return puVar5;
  }
  if (_Size < 0x10) {
    param_1[2] = _Size;
    param_1[3] = 0xf;
    memcpy(param_1,param_2,_Size);
    *(undefined1 *)((longlong)param_1 + _Size) = 0;
    return param_1;
  }
  uVar3 = _Size | 0xf;
  if (uVar3 < 0x8000000000000000) goto LAB_1400010af;
  uVar6 = 0x8000000000000027;
  puVar7 = auStack_48;
  uVar3 = 0x7fffffffffffffff;
  while( true ) {
    *(undefined8 *)(puVar7 + -8) = 0x1400010a3;
    lVar4 = FUN_140002900(uVar6);
    if (lVar4 != 0) break;
    pcVar2 = (code *)swi(0x29);
    uVar3 = (*pcVar2)(5);
    puVar7 = puVar7 + 8;
LAB_1400010af:
    if (uVar3 < 0x16) {
      uVar3 = 0x16;
    }
    uVar1 = uVar3 + 1;
    if (uVar1 == 0) goto LAB_1400010f3;
    if (uVar1 < 0x1000) {
      *(undefined8 *)(puVar7 + -8) = 0x1400010f0;
      _Dst = (void *)FUN_140002900(uVar1);
      goto LAB_1400010f3;
    }
    uVar6 = uVar3 + 0x28;
    if (uVar6 <= uVar1) {
                    /* WARNING: Subroutine does not return */
      *(undefined **)(puVar7 + -8) = &UNK_140001129;
      FUN_140001700();
    }
  }
  _Dst = (void *)(lVar4 + 0x27U & 0xffffffffffffffe0);
  *(longlong *)((longlong)_Dst - 8) = lVar4;
LAB_1400010f3:
  *param_1 = _Dst;
  param_1[2] = _Size;
  param_1[3] = uVar3;
  *(undefined8 *)(puVar7 + -8) = 0x14000110c;
  memcpy(_Dst,param_2,_Size);
  *(undefined1 *)((longlong)_Dst + _Size) = 0;
  return param_1;
}

