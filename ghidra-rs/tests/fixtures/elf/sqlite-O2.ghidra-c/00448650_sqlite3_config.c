
/* WARNING: Removing unreachable block (ram,0x00448c24) */
/* WARNING: Removing unreachable block (ram,0x00448b90) */
/* WARNING: Removing unreachable block (ram,0x00448b70) */
/* WARNING: Removing unreachable block (ram,0x00448c1a) */
/* WARNING: Removing unreachable block (ram,0x00448c42) */
/* WARNING: Removing unreachable block (ram,0x00448c10) */
/* WARNING: Removing unreachable block (ram,0x00448b40) */
/* WARNING: Removing unreachable block (ram,0x00448c06) */
/* WARNING: Removing unreachable block (ram,0x00448bb0) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffffd0 : 0x004487b8 */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined4 sqlite3_config(undefined4 param_1,long *param_2,undefined4 param_3)

{
  long lVar1;
  long lVar2;
  undefined1 uVar3;
  undefined4 uVar4;
  long in_FS_OFFSET;
  long *local_30;
  long *local_28;
  undefined4 local_20;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  if (DAT_004d92b4 == 0) {
    uVar4 = 0;
    uVar3 = SUB81(local_30,0);
    switch(param_1) {
    case 4:
      DAT_004d9180 = *local_30;
      DAT_004d9188 = local_30[1];
      DAT_004d9190 = local_30[2];
      DAT_004d9198 = local_30[3];
      DAT_004d91a0 = local_30[4];
      DAT_004d91a8 = local_30[5];
      DAT_004d91b0 = local_30[6];
      DAT_004d91b8 = local_30[7];
      break;
    case 5:
      if (DAT_004d9180 == 0) {
        sqlite3_config(4,&defaultMethods_12);
      }
      lVar2 = DAT_004d9188;
      *param_2 = DAT_004d9180;
      param_2[1] = lVar2;
      lVar2 = DAT_004d9198;
      param_2[2] = DAT_004d9190;
      param_2[3] = lVar2;
      lVar2 = DAT_004d91a8;
      param_2[4] = DAT_004d91a0;
      param_2[5] = lVar2;
      lVar2 = DAT_004d91b8;
      param_2[6] = DAT_004d91b0;
      param_2[7] = lVar2;
      break;
    default:
      uVar4 = 1;
      break;
    case 7:
      DAT_004d92a4 = local_20;
      DAT_004d9298 = param_2;
      DAT_004d92a0 = param_3;
      break;
    case 9:
      sqlite3Config = local_30._0_4_;
      break;
    case 0xd:
      local_30._0_4_ = SUB84(param_2,0);
      DAT_004d9174 = local_30._0_4_;
      DAT_004d9178 = local_28._0_4_;
      break;
    case 0xe:
      break;
    case 0x10:
      DAT_004d92e0 = local_28;
      DAT_004d92d8 = param_2;
      break;
    case 0x11:
      DAT_004d9166 = uVar3;
      break;
    case 0x12:
      _DAT_004d9208 = *local_30;
      DAT_004d9210 = local_30[1];
      DAT_004d9218 = local_30[2];
      DAT_004d9220 = local_30[3];
      _DAT_004d9228 = local_30[4];
      DAT_004d9230 = local_30[5];
      DAT_004d9238 = local_30[6];
      DAT_004d9240 = local_30[7];
      _DAT_004d9248 = local_30[8];
      DAT_004d9250 = local_30[9];
      _DAT_004d9258 = local_30[10];
      DAT_004d9260 = local_30[0xb];
      DAT_004d9268 = local_30[0xc];
      break;
    case 0x13:
      if (DAT_004d9218 == 0) {
        sqlite3_config(0x12,defaultMethods_3);
      }
      lVar2 = DAT_004d9210;
      *param_2 = _DAT_004d9208;
      param_2[1] = lVar2;
      lVar2 = DAT_004d9220;
      param_2[2] = DAT_004d9218;
      param_2[3] = lVar2;
      lVar2 = DAT_004d9230;
      param_2[4] = _DAT_004d9228;
      param_2[5] = lVar2;
      lVar2 = DAT_004d9240;
      param_2[6] = DAT_004d9238;
      param_2[7] = lVar2;
      lVar2 = DAT_004d9250;
      param_2[8] = _DAT_004d9248;
      param_2[9] = lVar2;
      lVar2 = DAT_004d9260;
      param_2[10] = _DAT_004d9258;
      param_2[0xb] = lVar2;
      param_2[0xc] = DAT_004d9268;
      break;
    case 0x14:
      DAT_004d9167 = uVar3;
      break;
    case 0x16:
      if ((long *)0x7fff0000 < local_28) {
        local_28 = (long *)0x7fff0000;
      }
      if ((long)param_2 < 0) {
        param_2 = (long *)0x0;
      }
      DAT_004d9288 = param_2;
      if ((long)local_28 < (long)param_2) {
        DAT_004d9288 = local_28;
      }
      DAT_004d9290 = local_28;
      break;
    case 0x18:
      *(undefined4 *)local_30 = 0x108;
      break;
    case 0x19:
      DAT_004d92b0 = local_30._0_4_;
      break;
    case 0x1a:
      DAT_004d917c = local_30._0_4_;
      break;
    case 0x1b:
      DAT_004d9168 = uVar3;
      break;
    case 0x1d:
      DAT_004d92e8 = local_30;
    }
  }
  else {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x28c50,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar4 = 0x15;
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

