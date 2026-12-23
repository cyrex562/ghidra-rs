
undefined8
sqlite3_wal_checkpoint_v2
          (long param_1,byte *param_2,uint param_3,undefined4 *param_4,undefined4 *param_5)

{
  byte bVar1;
  int iVar2;
  undefined8 uVar3;
  ulong uVar4;
  undefined8 *puVar5;
  byte *pbVar6;
  byte *pbVar7;
  
  if (param_4 != (undefined4 *)0x0) {
    *param_4 = 0xffffffff;
  }
  if (param_5 != (undefined4 *)0x0) {
    *param_5 = 0xffffffff;
  }
  if (3 < param_3) {
    return 0x15;
  }
  if ((param_2 == (byte *)0x0) || (*param_2 == 0)) {
    uVar4 = 0xc;
LAB_01046ea4:
    *(undefined4 *)(param_1 + 0x288) = 0;
    iVar2 = sqlite3Checkpoint(param_1,uVar4);
    *(int *)(param_1 + 0x50) = iVar2;
    if ((iVar2 != 0) || (*(long *)(param_1 + 0x188) != 0)) {
      sqlite3ErrorFinish(param_1,iVar2);
    }
    if ((iVar2 == 0) && (*(char *)(param_1 + 99) == '\0')) {
      uVar3 = 0;
      iVar2 = *(int *)(param_1 + 0xd0);
      goto joined_r0x01046ee8;
    }
  }
  else {
    uVar4 = (ulong)(*(int *)(param_1 + 0x28) - 1);
    if (0 < *(int *)(param_1 + 0x28)) {
      puVar5 = (undefined8 *)(*(long *)(param_1 + 0x20) + uVar4 * 0x20);
      do {
        pbVar6 = (byte *)*puVar5;
        iVar2 = (int)uVar4;
        if (pbVar6 != (byte *)0x0) {
          pbVar7 = param_2;
          do {
            bVar1 = *pbVar6;
            if (bVar1 == *pbVar7) {
              if (bVar1 == 0) {
                if (-1 < iVar2) goto LAB_01046ea4;
                goto LAB_01046ef4;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar7]) break;
            pbVar6 = pbVar6 + 1;
            pbVar7 = pbVar7 + 1;
          } while( true );
        }
        if (iVar2 == 0) {
          pbVar6 = &DAT_01002ed9;
          pbVar7 = param_2;
          do {
            bVar1 = *pbVar6;
            if (bVar1 == *pbVar7) {
              if (bVar1 == 0) {
                uVar4 = 0;
                goto LAB_01046ea4;
              }
            }
            else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar7]) break;
            pbVar6 = pbVar6 + 1;
            pbVar7 = pbVar7 + 1;
          } while( true );
        }
        uVar4 = (ulong)(iVar2 - 1);
        puVar5 = puVar5 + -4;
      } while (0 < iVar2);
    }
LAB_01046ef4:
    iVar2 = 1;
    sqlite3ErrorWithMsg(param_1,1,"unknown database: %s",param_2);
  }
  uVar3 = apiHandleError(param_1,iVar2);
  iVar2 = *(int *)(param_1 + 0xd0);
joined_r0x01046ee8:
  if (iVar2 == 0) {
    *(undefined4 *)(param_1 + 400) = 0;
  }
  return uVar3;
}

