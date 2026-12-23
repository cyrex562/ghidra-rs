
void sqlite3SetString(undefined8 *param_1,long param_2,c_char *param_3)

{
  int iVar1;
  usize uVar2;
  ____u8 dest;
  undefined8 uVar3;
  undefined8 *puVar4;
  
  puVar4 = (undefined8 *)*param_1;
  if (puVar4 == (undefined8 *)0x0) goto LAB_0107ba30;
  if (param_2 != 0) {
    if (*(long *)(param_2 + 0x2f8) != 0) {
      measureAllocationSize(param_2,puVar4);
      goto LAB_0107ba30;
    }
    if (puVar4 < *(undefined8 **)(param_2 + 0x1e8)) {
      if (*(undefined8 **)(param_2 + 0x1d8) <= puVar4) {
        uVar3 = *(undefined8 *)(param_2 + 0x1d0);
        *(undefined8 **)(param_2 + 0x1d0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_0107ba30;
      }
      if (*(undefined8 **)(param_2 + 0x1e0) <= puVar4) {
        uVar3 = *(undefined8 *)(param_2 + 0x1c0);
        *(undefined8 **)(param_2 + 0x1c0) = puVar4;
        *puVar4 = uVar3;
        goto LAB_0107ba30;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar4);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar4);
LAB_0107ba30:
  if (param_3 == (c_char *)0x0) {
    dest = (____u8)0x0;
  }
  else {
    uVar2 = strlen(param_3);
    if (param_2 == 0) {
      dest = (____u8)sqlite3Malloc(uVar2 + 1);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(param_2,uVar2 + 1);
    }
    if (dest != (____u8)0x0) {
      memcpyFast(dest,param_3,uVar2 + 1);
    }
  }
  *param_1 = dest;
  return;
}

