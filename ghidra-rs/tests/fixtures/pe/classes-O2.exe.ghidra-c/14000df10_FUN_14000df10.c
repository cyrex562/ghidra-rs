
undefined8 * FUN_14000df10(byte *param_1,byte *param_2,undefined8 param_3,ulonglong param_4)

{
  ulonglong uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  int *piVar6;
  ulonglong uVar7;
  undefined8 *puVar8;
  wchar_t **_EndPtr;
  byte *pbVar9;
  wchar_t *_Str;
  ulonglong uVar10;
  longlong *in_R8;
  ulonglong uVar11;
  int _Radix;
  bool bVar12;
  ulonglong uVar13;
  wchar_t *local_60;
  undefined1 local_58 [8];
  ulonglong local_50;
  undefined8 *local_48;
  
  _Radix = (int)param_4;
  uVar11 = param_4 & 0xffffffff;
  local_60 = (wchar_t *)0x0;
  if ((*param_2 & 1) == 0) {
    _Str = (wchar_t *)(param_2 + 2);
  }
  else {
    _Str = *(wchar_t **)(param_2 + 0x10);
  }
  puVar5 = (uint *)_errno();
  uVar3 = *puVar5;
  piVar6 = _errno();
  *piVar6 = 0;
  _EndPtr = &local_60;
  uVar4 = wcstol(_Str,_EndPtr,_Radix);
  puVar8 = (undefined8 *)(ulonglong)uVar4;
  puVar5 = (uint *)_errno();
  uVar4 = *puVar5;
  *puVar5 = uVar3;
  if (uVar4 == 0x22) {
    bVar2 = *param_1;
    if ((bVar2 & 1) == 0) {
      uVar10 = (ulonglong)(bVar2 >> 1);
    }
    else {
      uVar10 = *(ulonglong *)(param_1 + 8);
    }
    uVar1 = uVar10 + 0xe;
    if (uVar1 < 0xfffffffffffffff7) {
      pbVar9 = *(byte **)(param_1 + 0x10);
      if (uVar1 < 0x17) {
        bVar12 = false;
        local_58[0] = (char)uVar1 * '\x02';
      }
      else {
        uVar7 = (uVar1 & 0xfffffffffffffff8) + 8;
        uVar13 = 0x1a;
        if (uVar7 != 0x18) {
          uVar13 = uVar7;
        }
        puVar8 = (undefined8 *)FUN_140004c30(uVar13,_EndPtr,uVar11,param_4);
        local_58 = (undefined1  [8])(uVar13 | 1);
        bVar12 = true;
        local_50 = uVar1;
        local_48 = puVar8;
      }
      if ((bVar2 & 1) == 0) {
        pbVar9 = param_1 + 1;
      }
      if (!bVar12) {
        puVar8 = (undefined8 *)(local_58 + 1);
      }
      uVar11 = uVar10;
      FUN_14000ff70(puVar8,(undefined8 *)pbVar9,uVar10);
      *(undefined8 *)((longlong)puVar8 + uVar10) = 0x666f2074756f203a;
      *(undefined8 *)((longlong)puVar8 + uVar10 + 6) = 0x65676e617220666f;
      *(undefined1 *)((longlong)puVar8 + uVar10 + 0xe) = 0;
      puVar8 = (undefined8 *)(local_58 + 1);
      if (((ulonglong)(byte)local_58[0] & 1) != 0) {
        puVar8 = local_48;
      }
                    /* WARNING: Subroutine does not return */
      FUN_14000b480(puVar8,pbVar9,uVar11,param_4);
    }
  }
  else {
    if ((longlong)local_60 - (longlong)_Str != 0) {
      if (in_R8 != (longlong *)0x0) {
        *in_R8 = (longlong)local_60 - (longlong)_Str >> 1;
      }
      return puVar8;
    }
    bVar2 = *param_1;
    if ((bVar2 & 1) == 0) {
      uVar10 = (ulonglong)(bVar2 >> 1);
    }
    else {
      uVar10 = *(ulonglong *)(param_1 + 8);
    }
    uVar1 = uVar10 + 0xf;
    if (uVar1 < 0xfffffffffffffff7) {
      pbVar9 = *(byte **)(param_1 + 0x10);
      if (uVar1 < 0x17) {
        bVar12 = false;
        local_58[0] = (char)uVar1 * '\x02';
      }
      else {
        uVar7 = (uVar1 & 0xfffffffffffffff8) + 8;
        uVar13 = 0x1a;
        if (uVar7 != 0x18) {
          uVar13 = uVar7;
        }
        puVar8 = (undefined8 *)FUN_140004c30(uVar13,_EndPtr,uVar11,param_4);
        local_58 = (undefined1  [8])(uVar13 | 1);
        bVar12 = true;
        local_50 = uVar1;
        local_48 = puVar8;
      }
      if ((bVar2 & 1) == 0) {
        pbVar9 = param_1 + 1;
      }
      if (!bVar12) {
        puVar8 = (undefined8 *)(local_58 + 1);
      }
      uVar11 = uVar10;
      FUN_14000ff70(puVar8,(undefined8 *)pbVar9,uVar10);
      *(undefined8 *)((longlong)puVar8 + uVar10) = 0x6e6f63206f6e203a;
      *(undefined8 *)((longlong)puVar8 + uVar10 + 7) = 0x6e6f69737265766e;
      *(undefined1 *)((longlong)puVar8 + uVar10 + 0xf) = 0;
      puVar8 = (undefined8 *)(local_58 + 1);
      if (((ulonglong)(byte)local_58[0] & 1) != 0) {
        puVar8 = local_48;
      }
      puVar8 = (undefined8 *)FUN_14000de80(puVar8,pbVar9,uVar11,param_4);
      if (((ulonglong)(byte)local_58[0] & 1) != 0) {
        FUN_140004d10(local_48);
      }
                    /* WARNING: Subroutine does not return */
      FUN_14000e9f0(puVar8,pbVar9,param_3,param_4);
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_140007db0((ulonglong)uVar4,_EndPtr,uVar11,param_4);
}

