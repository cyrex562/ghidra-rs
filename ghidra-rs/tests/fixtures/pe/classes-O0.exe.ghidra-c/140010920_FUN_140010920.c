
undefined8 * FUN_140010920(byte *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  ulonglong uVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  int *piVar6;
  undefined8 *extraout_RAX;
  ulonglong uVar7;
  undefined8 *extraout_RAX_00;
  byte *in_RDX;
  wchar_t **_EndPtr;
  byte *pbVar8;
  wchar_t *_Str;
  undefined8 *puVar9;
  ulonglong uVar10;
  longlong *in_R8;
  ulonglong uVar11;
  uint in_R9D;
  uint uVar12;
  undefined4 in_register_0000008c;
  bool bVar13;
  ulonglong uVar14;
  undefined8 uVar15;
  wchar_t *local_60;
  undefined1 local_58 [8];
  ulonglong local_50;
  undefined8 *local_48;
  
  local_60 = (wchar_t *)0x0;
  if ((*in_RDX & 1) == 0) {
    _Str = (wchar_t *)(in_RDX + 2);
  }
  else {
    _Str = *(wchar_t **)(in_RDX + 0x10);
  }
  uVar12 = in_R9D;
  puVar5 = (uint *)_errno();
  uVar3 = *puVar5;
  piVar6 = _errno();
  *piVar6 = 0;
  _EndPtr = &local_60;
  uVar11 = (ulonglong)in_R9D;
  uVar4 = wcstol(_Str,_EndPtr,in_R9D);
  puVar9 = (undefined8 *)(ulonglong)uVar4;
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
      pbVar8 = *(byte **)(param_1 + 0x10);
      if (uVar1 < 0x17) {
        bVar13 = false;
        local_58[0] = (char)uVar1 * '\x02';
      }
      else {
        uVar7 = (uVar1 & 0xfffffffffffffff8) + 8;
        uVar14 = 0x1a;
        if (uVar7 != 0x18) {
          uVar14 = uVar7;
        }
        FUN_140007640(uVar14,_EndPtr,uVar11,CONCAT44(in_register_0000008c,uVar12));
        local_58 = (undefined1  [8])(uVar14 | 1);
        bVar13 = true;
        puVar9 = extraout_RAX;
        local_50 = uVar1;
        local_48 = extraout_RAX;
      }
      if ((bVar2 & 1) == 0) {
        pbVar8 = param_1 + 1;
      }
      if (!bVar13) {
        puVar9 = (undefined8 *)(local_58 + 1);
      }
      uVar11 = uVar10;
      FUN_140012980(puVar9,(undefined8 *)pbVar8,uVar10);
      *(undefined8 *)((longlong)puVar9 + uVar10) = 0x666f2074756f203a;
      *(undefined8 *)((longlong)puVar9 + uVar10 + 6) = 0x65676e617220666f;
      *(undefined1 *)((longlong)puVar9 + uVar10 + 0xe) = 0;
      puVar9 = (undefined8 *)(local_58 + 1);
      if (((ulonglong)(byte)local_58[0] & 1) != 0) {
        puVar9 = local_48;
      }
                    /* WARNING: Subroutine does not return */
      FUN_14000de90(puVar9,pbVar8,uVar11,CONCAT44(in_register_0000008c,uVar12));
    }
  }
  else {
    if ((longlong)local_60 - (longlong)_Str != 0) {
      if (in_R8 != (longlong *)0x0) {
        *in_R8 = (longlong)local_60 - (longlong)_Str >> 1;
      }
      return puVar9;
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
      pbVar8 = *(byte **)(param_1 + 0x10);
      if (uVar1 < 0x17) {
        bVar13 = false;
        local_58[0] = (char)uVar1 * '\x02';
      }
      else {
        uVar7 = (uVar1 & 0xfffffffffffffff8) + 8;
        uVar14 = 0x1a;
        if (uVar7 != 0x18) {
          uVar14 = uVar7;
        }
        FUN_140007640(uVar14,_EndPtr,uVar11,CONCAT44(in_register_0000008c,uVar12));
        local_58 = (undefined1  [8])(uVar14 | 1);
        bVar13 = true;
        puVar9 = extraout_RAX_00;
        local_50 = uVar1;
        local_48 = extraout_RAX_00;
      }
      if ((bVar2 & 1) == 0) {
        pbVar8 = param_1 + 1;
      }
      if (!bVar13) {
        puVar9 = (undefined8 *)(local_58 + 1);
      }
      uVar11 = uVar10;
      FUN_140012980(puVar9,(undefined8 *)pbVar8,uVar10);
      *(undefined8 *)((longlong)puVar9 + uVar10) = 0x6e6f63206f6e203a;
      *(undefined8 *)((longlong)puVar9 + uVar10 + 7) = 0x6e6f69737265766e;
      *(undefined1 *)((longlong)puVar9 + uVar10 + 0xf) = 0;
      puVar9 = (undefined8 *)(local_58 + 1);
      if (((ulonglong)(byte)local_58[0] & 1) != 0) {
        puVar9 = local_48;
      }
      uVar15 = FUN_140010890(puVar9,pbVar8,uVar11,CONCAT44(in_register_0000008c,uVar12));
      if (((ulonglong)(byte)local_58[0] & 1) != 0) {
        uVar15 = FUN_140007720(local_48);
      }
                    /* WARNING: Subroutine does not return */
      FUN_140011400(uVar15,param_2,param_3,param_4);
    }
  }
                    /* WARNING: Subroutine does not return */
  FUN_14000a7c0((ulonglong)uVar4,_EndPtr,uVar11,CONCAT44(in_register_0000008c,uVar12));
}

