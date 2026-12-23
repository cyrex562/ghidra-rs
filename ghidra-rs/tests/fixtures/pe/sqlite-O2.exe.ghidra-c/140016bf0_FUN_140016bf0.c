
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined8 FUN_140016bf0(undefined4 param_1,longlong *param_2,longlong *param_3,undefined4 param_4)

{
  longlong lVar1;
  undefined1 uVar2;
  undefined8 uVar3;
  undefined4 local_res10;
  undefined4 local_res18;
  
  if (DAT_14011cb7c == 0) {
    uVar3 = 0;
    local_res10._0_1_ = SUB81(param_2,0);
    uVar2 = (undefined1)local_res10;
    local_res10 = SUB84(param_2,0);
    local_res18 = SUB84(param_3,0);
    switch(param_1) {
    case 4:
      DAT_14011ca48 = *param_2;
      DAT_14011ca50 = param_2[1];
      DAT_14011ca58 = param_2[2];
      DAT_14011ca60 = param_2[3];
      DAT_14011ca68 = param_2[4];
      DAT_14011ca70 = param_2[5];
      DAT_14011ca78 = param_2[6];
      DAT_14011ca80 = param_2[7];
      break;
    case 5:
      if (DAT_14011ca48 == 0) {
        FUN_140016bf0(4,(longlong *)&PTR_FUN_1401083a8,param_3,param_4);
      }
      lVar1 = DAT_14011ca80;
      param_2[6] = DAT_14011ca78;
      param_2[7] = lVar1;
      lVar1 = DAT_14011ca70;
      param_2[4] = DAT_14011ca68;
      param_2[5] = lVar1;
      lVar1 = DAT_14011ca60;
      param_2[2] = DAT_14011ca58;
      param_2[3] = lVar1;
      lVar1 = DAT_14011ca50;
      *param_2 = DAT_14011ca48;
      param_2[1] = lVar1;
      break;
    default:
      uVar3 = 1;
      break;
    case 7:
      DAT_14011cb68 = local_res18;
      DAT_14011cb60 = param_2;
      DAT_14011cb6c = param_4;
      break;
    case 9:
      DAT_14011ca28 = local_res10;
      break;
    case 0xd:
      DAT_14011ca3c = local_res10;
      DAT_14011ca40 = local_res18;
      break;
    case 0xe:
      break;
    case 0x10:
      DAT_14011cba0 = param_2;
      DAT_14011cba8 = param_3;
      break;
    case 0x11:
      DAT_14011ca2e = uVar2;
      break;
    case 0x12:
      DAT_14011cb30 = param_2[0xc];
      DAT_14011cb20 = param_2[10];
      DAT_14011cb28 = param_2[0xb];
      DAT_14011cb10 = param_2[8];
      DAT_14011cb18 = param_2[9];
      _DAT_14011cad0 = *param_2;
      DAT_14011cad8 = param_2[1];
      DAT_14011cae0 = param_2[2];
      DAT_14011cae8 = param_2[3];
      DAT_14011caf0 = param_2[4];
      DAT_14011caf8 = param_2[5];
      DAT_14011cb00 = param_2[6];
      DAT_14011cb08 = param_2[7];
      break;
    case 0x13:
      if (DAT_14011cae0 == 0) {
        FUN_140016bf0(0x12,(longlong *)&DAT_140108438,param_3,param_4);
      }
      param_2[0xc] = DAT_14011cb30;
      lVar1 = DAT_14011cb28;
      param_2[10] = DAT_14011cb20;
      param_2[0xb] = lVar1;
      lVar1 = DAT_14011cb18;
      param_2[8] = DAT_14011cb10;
      param_2[9] = lVar1;
      lVar1 = DAT_14011cb08;
      param_2[6] = DAT_14011cb00;
      param_2[7] = lVar1;
      lVar1 = DAT_14011caf8;
      param_2[4] = DAT_14011caf0;
      param_2[5] = lVar1;
      lVar1 = DAT_14011cae8;
      param_2[2] = DAT_14011cae0;
      param_2[3] = lVar1;
      lVar1 = DAT_14011cad8;
      *param_2 = _DAT_14011cad0;
      param_2[1] = lVar1;
      break;
    case 0x14:
      DAT_14011ca2f = uVar2;
      break;
    case 0x16:
      DAT_14011cb58 = (longlong *)0x7fff0000;
      if (param_3 < (longlong *)0x7fff0000) {
        DAT_14011cb58 = param_3;
      }
      uVar3 = 0;
      DAT_14011cb50 = (longlong *)0x0;
      if (0 < (longlong)param_2) {
        DAT_14011cb50 = param_2;
      }
      if ((longlong)DAT_14011cb58 < (longlong)param_2) {
        DAT_14011cb50 = DAT_14011cb58;
      }
      break;
    case 0x18:
      *(undefined4 *)param_2 = 0x108;
      break;
    case 0x19:
      _DAT_14011cb78 = local_res10;
      break;
    case 0x1a:
      DAT_14011ca44 = local_res10;
      break;
    case 0x1b:
      DAT_14011ca30 = uVar2;
      break;
    case 0x1d:
      DAT_14011cbb0 = param_2;
    }
  }
  else {
    uVar3 = 0x15;
    FUN_140005f90(0x15,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65303013837843e-314,0x28c50
                 );
  }
  return uVar3;
}

