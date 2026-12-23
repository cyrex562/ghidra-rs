
/* WARNING: Removing unreachable block (ram,0x0104510c) */
/* WARNING: Removing unreachable block (ram,0x010450ec) */
/* WARNING: Removing unreachable block (ram,0x01044ee0) */
/* WARNING: Removing unreachable block (ram,0x01044f40) */
/* WARNING: Removing unreachable block (ram,0x01044fc8) */
/* WARNING: Removing unreachable block (ram,0x01044fd8) */
/* WARNING: Removing unreachable block (ram,0x01044f00) */
/* WARNING: Removing unreachable block (ram,0x01045174) */
/* WARNING: Removing unreachable block (ram,0x010450cc) */
/* WARNING: Removing unreachable block (ram,0x01045094) */
/* WARNING: Removing unreachable block (ram,0x010450ac) */
/* WARNING: Removing unreachable block (ram,0x01044f90) */
/* WARNING: Removing unreachable block (ram,0x01044fa8) */
/* WARNING: Removing unreachable block (ram,0x01044f20) */
/* WARNING: Removing unreachable block (ram,0x01045014) */
/* WARNING: Removing unreachable block (ram,0x0104502c) */
/* WARNING: Removing unreachable block (ram,0x01045044) */
/* WARNING: Removing unreachable block (ram,0x01044f60) */
/* WARNING: Removing unreachable block (ram,0x010451bc) */
/* WARNING: Removing unreachable block (ram,0x01045064) */
/* WARNING: Removing unreachable block (ram,0x0104512c) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffff88 : 0x01044eec */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined8 sqlite3_config(undefined4 param_1,long *param_2,undefined4 param_3)

{
  undefined1 uVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  undefined8 uVar9;
  long *local_78;
  ulong local_70;
  undefined4 local_68;
  
  if (DAT_0111869c == 0) {
    uVar9 = 0;
    uVar1 = SUB81(local_78,0);
    switch(param_1) {
    case 4:
      uVar9 = 0;
      DAT_01118590 = local_78[5];
      DAT_01118588 = local_78[4];
      DAT_011185a0 = local_78[7];
      DAT_01118598 = local_78[6];
      DAT_01118570 = local_78[1];
      DAT_01118568 = *local_78;
      DAT_01118580 = local_78[3];
      DAT_01118578 = local_78[2];
      break;
    case 5:
      if (DAT_01118568 == 0) {
        sqlite3_config(4,&sqlite3MemSetDefault_defaultMethods);
        local_78 = param_2;
      }
      lVar8 = DAT_011185a0;
      lVar7 = DAT_01118598;
      lVar6 = DAT_01118588;
      lVar5 = DAT_01118580;
      lVar4 = DAT_01118578;
      lVar3 = DAT_01118570;
      lVar2 = DAT_01118568;
      uVar9 = 0;
      local_78[5] = DAT_01118590;
      local_78[4] = lVar6;
      local_78[7] = lVar8;
      local_78[6] = lVar7;
      local_78[1] = lVar3;
      *local_78 = lVar2;
      local_78[3] = lVar5;
      local_78[2] = lVar4;
      break;
    default:
      uVar9 = 1;
      break;
    case 7:
      DAT_0111868c = local_68;
      uVar9 = 0;
      DAT_01118680 = param_2;
      DAT_01118688 = param_3;
      break;
    case 9:
      sqlite3Config = local_78._0_4_;
      uVar9 = 0;
      break;
    case 0xd:
      local_78._0_4_ = SUB84(param_2,0);
      DAT_0111855c = local_78._0_4_;
      DAT_01118560 = (undefined4)local_70;
      uVar9 = 0;
      break;
    case 0xe:
      break;
    case 0x10:
      DAT_011186c8 = local_70;
      uVar9 = 0;
      DAT_011186c0 = param_2;
      break;
    case 0x11:
      uVar9 = 0;
      DAT_0111854e = uVar1;
      break;
    case 0x12:
      uVar9 = 0;
      DAT_01118608 = local_78[3];
      DAT_01118600 = local_78[2];
      DAT_01118618 = local_78[5];
      DAT_01118610 = local_78[4];
      DAT_011185f8 = local_78[1];
      _DAT_011185f0 = *local_78;
      DAT_01118638 = local_78[9];
      DAT_01118630 = local_78[8];
      DAT_01118648 = local_78[0xb];
      DAT_01118640 = local_78[10];
      DAT_01118650 = local_78[0xc];
      DAT_01118628 = local_78[7];
      DAT_01118620 = local_78[6];
      break;
    case 0x13:
      if (DAT_01118600 == 0) {
        sqlite3_config(0x12,sqlite3PCacheSetDefault_defaultMethods);
        local_78 = param_2;
      }
      lVar6 = DAT_01118618;
      lVar5 = DAT_01118610;
      lVar4 = DAT_01118608;
      lVar3 = DAT_01118600;
      lVar2 = _DAT_011185f0;
      uVar9 = 0;
      local_78[1] = DAT_011185f8;
      *local_78 = lVar2;
      local_78[3] = lVar4;
      local_78[2] = lVar3;
      local_78[5] = lVar6;
      local_78[4] = lVar5;
      lVar7 = DAT_01118648;
      lVar6 = DAT_01118640;
      lVar5 = DAT_01118638;
      lVar4 = DAT_01118630;
      lVar3 = DAT_01118628;
      lVar2 = DAT_01118620;
      local_78[0xc] = DAT_01118650;
      local_78[9] = lVar5;
      local_78[8] = lVar4;
      local_78[0xb] = lVar7;
      local_78[10] = lVar6;
      local_78[7] = lVar3;
      local_78[6] = lVar2;
      break;
    case 0x14:
      uVar9 = 0;
      DAT_0111854f = uVar1;
      break;
    case 0x16:
      uVar9 = 0;
      if (0x7ffeffff < local_70) {
        local_70 = 0x7fff0000;
      }
      DAT_01118670 = local_70;
      if ((long)param_2 <= (long)local_70) {
        DAT_01118670 = (ulong)param_2 & ((long)param_2 >> 0x3f ^ 0xffffffffffffffffU);
      }
      DAT_01118678 = local_70;
      break;
    case 0x18:
      uVar9 = 0;
      *(undefined4 *)local_78 = 0x108;
      break;
    case 0x19:
      DAT_01118698 = local_78._0_4_;
      uVar9 = 0;
      break;
    case 0x1a:
      DAT_01118564 = local_78._0_4_;
      uVar9 = 0;
      break;
    case 0x1b:
      uVar9 = 0;
      DAT_01118550 = uVar1;
      break;
    case 0x1d:
      DAT_011186d0 = local_78;
      uVar9 = 0;
    }
  }
  else {
    uVar9 = 0x15;
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x28c50,&DAT_01004379);
  }
  return uVar9;
}

