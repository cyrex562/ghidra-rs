
undefined8 *
FUN_140001130(undefined8 *param_1,ulonglong param_2,undefined8 param_3,void *param_4,size_t param_5)

{
  ulonglong uVar1;
  void *pvVar2;
  size_t _Size;
  ulonglong uVar3;
  code *pcVar4;
  longlong lVar5;
  undefined8 *puVar6;
  void *pvVar7;
  ulonglong uVar8;
  void *_Src;
  undefined1 *puVar9;
  void *unaff_RDI;
  undefined1 auStack_48 [8];
  undefined1 auStack_40 [24];
  
  _Size = param_1[2];
  _Src = (void *)0x7fffffffffffffff;
  if (0x7fffffffffffffff - _Size < param_2) {
    FUN_140001720();
    pcVar4 = (code *)swi(3);
    puVar6 = (undefined8 *)(*pcVar4)();
    return puVar6;
  }
  uVar3 = param_1[3];
  pvVar7 = (void *)(_Size + param_2 | 0xf);
  if ((pvVar7 < (void *)0x8000000000000000) && (uVar3 <= 0x7fffffffffffffff - (uVar3 >> 1))) {
    pvVar2 = (void *)((uVar3 >> 1) + uVar3);
    _Src = pvVar7;
    if (pvVar7 < pvVar2) {
      _Src = pvVar2;
    }
    uVar1 = (longlong)_Src + 1;
    if (uVar1 == 0) {
      unaff_RDI = (void *)0x0;
    }
    else {
      if (0xfff < uVar1) {
        uVar8 = (longlong)_Src + 0x28;
        if (uVar8 <= uVar1) {
                    /* WARNING: Subroutine does not return */
          FUN_140001700();
        }
        goto LAB_1400011d7;
      }
      unaff_RDI = (void *)FUN_140002900(uVar1);
    }
LAB_1400011fa:
    param_1[2] = _Size + param_2;
    pvVar7 = (void *)((longlong)unaff_RDI + _Size);
    param_1[3] = _Src;
    if (uVar3 < 0x10) {
      memcpy(unaff_RDI,param_1,_Size);
      memcpy(pvVar7,param_4,param_5);
      *(undefined1 *)((longlong)pvVar7 + param_5) = 0;
      goto LAB_14000128a;
    }
    _Src = (void *)*param_1;
    memcpy(unaff_RDI,_Src,_Size);
    memcpy(pvVar7,param_4,param_5);
    puVar9 = auStack_48;
    *(undefined1 *)((longlong)pvVar7 + param_5) = 0;
    if (0xfff < uVar3 + 1) {
      puVar6 = (undefined8 *)((longlong)_Src + -8);
      _Src = (void *)((longlong)_Src + (-8 - (longlong)*puVar6));
      if (_Src < (void *)0x20) {
        free((void *)*puVar6);
        goto LAB_14000128a;
      }
      goto LAB_14000125e;
    }
  }
  else {
    uVar8 = 0x8000000000000027;
LAB_1400011d7:
    lVar5 = FUN_140002900(uVar8);
    if (lVar5 != 0) {
      unaff_RDI = (void *)(lVar5 + 0x27U & 0xffffffffffffffe0);
      *(longlong *)((longlong)unaff_RDI - 8) = lVar5;
      goto LAB_1400011fa;
    }
LAB_14000125e:
    pcVar4 = (code *)swi(0x29);
    (*pcVar4)(5);
    puVar9 = auStack_40;
  }
  *(undefined8 *)(puVar9 + -8) = 0x14000126d;
  free(_Src);
LAB_14000128a:
  *param_1 = unaff_RDI;
  return param_1;
}

