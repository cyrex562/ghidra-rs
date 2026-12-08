
ulonglong FUN_1400021c0(int param_1)

{
  ulonglong uVar1;
  code *pcVar2;
  int *piVar3;
  longlong lVar4;
  int *_Dst;
  ulonglong uVar5;
  ulonglong uVar6;
  int *_Dst_00;
  undefined1 *puVar7;
  undefined1 *puVar8;
  undefined1 *puVar9;
  ulonglong uVar10;
  size_t _Size;
  int iVar11;
  undefined8 uStack_90;
  undefined1 auStack_88 [8];
  undefined1 auStack_80 [24];
  int *local_68;
  int *piStack_60;
  int *local_58;
  
  puVar8 = auStack_88;
  puVar7 = auStack_88;
  puVar9 = auStack_88;
  local_68 = (int *)0x0;
  piStack_60 = (int *)0x0;
  local_58 = (int *)0x0;
  iVar11 = 0;
  if (0 < param_1 + 4) {
    do {
      piVar3 = piStack_60;
      _Dst_00 = local_68;
      if (piStack_60 == local_58) {
        uVar5 = (longlong)piStack_60 - (longlong)local_68;
        lVar4 = (longlong)uVar5 >> 2;
        if (lVar4 == 0x3fffffffffffffff) {
          FUN_140001740();
LAB_140002418:
                    /* WARNING: Subroutine does not return */
          FUN_140001700();
        }
        uVar6 = (longlong)local_58 - (longlong)local_68 >> 2;
        if (0x3fffffffffffffff - (uVar6 >> 1) < uVar6) goto LAB_140002418;
        uVar1 = lVar4 + 1;
        uVar6 = (uVar6 >> 1) + uVar6;
        uVar10 = uVar1;
        if (uVar1 <= uVar6) {
          uVar10 = uVar6;
        }
        if (0x3fffffffffffffff < uVar10) goto LAB_140002418;
        uVar6 = uVar10 * 4;
        if (uVar6 != 0) {
          if (uVar6 < 0x1000) {
            _Dst_00 = (int *)FUN_140002900(uVar6);
            goto LAB_1400022c4;
          }
          if (uVar6 + 0x27 <= uVar6) goto LAB_140002418;
          lVar4 = FUN_140002900(uVar6 + 0x27);
          if (lVar4 != 0) {
            _Dst_00 = (int *)(lVar4 + 0x27U & 0xffffffffffffffe0);
            *(longlong *)(_Dst_00 + -2) = lVar4;
            goto LAB_1400022c4;
          }
LAB_1400023e9:
          pcVar2 = (code *)swi(0x29);
          (*pcVar2)(5);
          puVar7 = auStack_80;
          goto LAB_1400023f0;
        }
        _Dst_00 = (int *)0x0;
LAB_1400022c4:
        uVar5 = uVar5 & 0xfffffffffffffffc;
        *(int *)((longlong)_Dst_00 + uVar5) = iVar11 * 5;
        if (piVar3 == piStack_60) {
          _Size = (longlong)piStack_60 - (longlong)local_68;
          _Dst = _Dst_00;
          piVar3 = local_68;
        }
        else {
          memcpy(_Dst_00,local_68,(longlong)piVar3 - (longlong)local_68);
          _Dst = (int *)(uVar5 + 4 + (longlong)_Dst_00);
          _Size = (longlong)piStack_60 - (longlong)piVar3;
        }
        memcpy(_Dst,piVar3,_Size);
        if (local_68 != (int *)0x0) {
          if ((ulonglong)(((longlong)local_58 - (longlong)local_68 >> 2) * 4) < 0x1000) {
            piVar3 = local_68;
          }
          else {
            piVar3 = *(int **)(local_68 + -2);
            if (0x1f < (ulonglong)((longlong)local_68 + (-8 - (longlong)piVar3)))
            goto LAB_1400023e9;
          }
          free(piVar3);
        }
        piStack_60 = _Dst_00 + uVar1;
        local_58 = _Dst_00 + uVar10;
        local_68 = _Dst_00;
      }
      else {
        *piStack_60 = iVar11 * 5;
        piStack_60 = piStack_60 + 1;
      }
      iVar11 = iVar11 + 1;
    } while (iVar11 < param_1 + 4);
  }
  uVar6 = 0;
  uVar5 = 0;
  if ((longlong)piStack_60 - (longlong)local_68 >> 2 != 0) {
    do {
      uVar6 = (ulonglong)(uint)((int)uVar6 + local_68[uVar5]);
      uVar5 = uVar5 + 1;
    } while (uVar5 < (ulonglong)((longlong)piStack_60 - (longlong)local_68 >> 2));
  }
  if (local_68 == (int *)0x0) goto LAB_1400023ff;
  piVar3 = local_68;
  if ((ulonglong)(((longlong)local_58 - (longlong)local_68 >> 2) * 4) < 0x1000) {
LAB_1400023f7:
    puVar9 = puVar8;
  }
  else {
    piVar3 = *(int **)(local_68 + -2);
    _Dst_00 = (int *)((longlong)local_68 + (-8 - (longlong)piVar3));
    if ((int *)0x1f < _Dst_00) {
LAB_1400023f0:
      pcVar2 = (code *)swi(0x29);
      (*pcVar2)(5);
      puVar8 = puVar7 + 8;
      piVar3 = _Dst_00;
      goto LAB_1400023f7;
    }
  }
  *(undefined8 *)(puVar9 + -8) = 0x1400023ff;
  free(piVar3);
LAB_1400023ff:
  return uVar6 & 0xffffffff;
}

