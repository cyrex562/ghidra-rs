
/* WARNING: Removing unreachable block (ram,0x010456e4) */
/* WARNING: Removing unreachable block (ram,0x010456f4) */
/* WARNING: Removing unreachable block (ram,0x01045704) */
/* WARNING: Removing unreachable block (ram,0x010456c4) */
/* WARNING: Removing unreachable block (ram,0x01045624) */
/* WARNING: Removing unreachable block (ram,0x01045634) */
/* WARNING: Heritage AFTER dead removal. Example location: s0xffffffffffffffa0 : 0x010456d0 */
/* WARNING: Restarted to delay deadcode elimination for space: stack */

undefined4 sqlite3_db_config(long param_1,undefined4 param_2,undefined8 param_3,undefined4 param_4)

{
  undefined4 uVar1;
  ulong uVar2;
  long lVar3;
  undefined1 *puVar4;
  ulong uVar5;
  undefined8 local_60;
  uint *local_58;
  undefined4 local_50;
  
  puVar4 = sqlite3_db_config_aFlagOp;
  switch(param_2) {
  case 1000:
    **(undefined8 **)(param_1 + 0x20) = local_60;
    return 0;
  case 0x3e9:
    uVar1 = setupLookaside(param_1,param_3,param_4,local_50);
    return uVar1;
  case 0x3eb:
    puVar4 = sqlite3_db_config_aFlagOp + 8;
    break;
  case 0x3ec:
    puVar4 = sqlite3_db_config_aFlagOp + 0x18;
    break;
  case 0x3ed:
    puVar4 = sqlite3_db_config_aFlagOp + 0x20;
    break;
  case 0x3ee:
    puVar4 = sqlite3_db_config_aFlagOp + 0x28;
    break;
  case 0x3ef:
    puVar4 = sqlite3_db_config_aFlagOp + 0x30;
    break;
  case 0x3f0:
    puVar4 = sqlite3_db_config_aFlagOp + 0x38;
    break;
  case 0x3f1:
    puVar4 = sqlite3_db_config_aFlagOp + 0x40;
    break;
  case 0x3f2:
    puVar4 = sqlite3_db_config_aFlagOp + 0x48;
  case 0x3ea:
    break;
  case 0x3f3:
    puVar4 = sqlite3_db_config_aFlagOp + 0x50;
    break;
  case 0x3f4:
    puVar4 = sqlite3_db_config_aFlagOp + 0x58;
    break;
  case 0x3f5:
    puVar4 = sqlite3_db_config_aFlagOp + 0x68;
    break;
  case 0x3f6:
    puVar4 = sqlite3_db_config_aFlagOp + 0x60;
    break;
  case 0x3f7:
    puVar4 = sqlite3_db_config_aFlagOp + 0x10;
    break;
  case 0x3f8:
    puVar4 = sqlite3_db_config_aFlagOp + 0x70;
    break;
  case 0x3f9:
    puVar4 = sqlite3_db_config_aFlagOp + 0x78;
    break;
  default:
    return 1;
  }
  local_60._0_4_ = (int)param_3;
  uVar5 = *(ulong *)(param_1 + 0x30);
  if ((int)local_60 < 1) {
    if ((int)local_60 != 0) goto LAB_0104568c;
    uVar2 = uVar5 & ((ulong)*(uint *)(puVar4 + 4) ^ 0xffffffffffffffff);
  }
  else {
    uVar2 = uVar5 | *(uint *)(puVar4 + 4);
  }
  *(ulong *)(param_1 + 0x30) = uVar2;
  if (uVar5 != uVar2) {
    for (lVar3 = *(long *)(param_1 + 8); lVar3 != 0; lVar3 = *(long *)(lVar3 + 0x10)) {
      *(ushort *)(lVar3 + 0xce) = *(ushort *)(lVar3 + 0xce) & 0xfffc | 1;
    }
  }
LAB_0104568c:
  if (local_58 != (uint *)0x0) {
    *local_58 = (uint)((*(ulong *)(param_1 + 0x30) & (ulong)*(uint *)(puVar4 + 4)) != 0);
  }
  return 0;
}

