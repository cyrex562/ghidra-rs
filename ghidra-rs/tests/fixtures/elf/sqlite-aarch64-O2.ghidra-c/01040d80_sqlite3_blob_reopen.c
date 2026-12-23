
undefined8 sqlite3_blob_reopen(long param_1,undefined8 param_2)

{
  char *pcVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  undefined8 uVar5;
  undefined8 *local_18;
  
  if (param_1 == 0) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x175a6,&DAT_01004379);
    return 0x15;
  }
  lVar2 = *(long *)(param_1 + 0x20);
  if (*(long *)(param_1 + 0x18) == 0) {
    iVar3 = 4;
  }
  else {
    *(undefined4 *)(*(long *)(param_1 + 0x18) + 0x38) = 0;
    iVar3 = blobSeekToRow(param_1,param_2,&local_18);
    if (iVar3 == 0) {
      if (*(char *)(lVar2 + 99) == '\0') {
        return 0;
      }
    }
    else {
      pcVar1 = (char *)0x0;
      if (local_18 != (undefined8 *)0x0) {
        pcVar1 = "%s";
      }
      sqlite3ErrorWithMsg(lVar2,iVar3,pcVar1,local_18);
      if (local_18 != (undefined8 *)0x0) {
        if (lVar2 != 0) {
          if (*(long *)(lVar2 + 0x2f8) != 0) {
            measureAllocationSize(lVar2,local_18);
            goto LAB_01040ebc;
          }
          if (local_18 < *(undefined8 **)(lVar2 + 0x1e8)) {
            if (*(undefined8 **)(lVar2 + 0x1d8) <= local_18) {
              uVar5 = *(undefined8 *)(lVar2 + 0x1d0);
              *(undefined8 **)(lVar2 + 0x1d0) = local_18;
              *local_18 = uVar5;
              goto LAB_01040ebc;
            }
            if (*(undefined8 **)(lVar2 + 0x1e0) <= local_18) {
              uVar5 = *(undefined8 *)(lVar2 + 0x1c0);
              *(undefined8 **)(lVar2 + 0x1c0) = local_18;
              *local_18 = uVar5;
              goto LAB_01040ebc;
            }
          }
        }
        if (sqlite3Config != 0) {
          iVar4 = (*DAT_01118580)(local_18);
          sqlite3Stat = sqlite3Stat - iVar4;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(local_18);
      }
    }
  }
LAB_01040ebc:
  uVar5 = apiHandleError(lVar2,iVar3);
  return uVar5;
}

