
void sqlite3Expr(undefined8 param_1,int param_2,c_char *param_3)

{
  undefined4 uVar1;
  int iVar2;
  usize uVar3;
  undefined8 *puVar4;
  ulong len;
  uint uVar5;
  int local_24;
  
  if (param_3 == (c_char *)0x0) {
    uVar5 = 0;
    local_24 = 0;
  }
  else {
    uVar3 = strlen(param_3);
    uVar5 = (uint)uVar3 & 0x3fffffff;
    local_24 = 0;
    if ((param_2 == 0x9a) && (iVar2 = sqlite3GetInt32(param_3,&local_24), iVar2 != 0)) {
      iVar2 = 0;
      goto LAB_0108f0d8;
    }
  }
  iVar2 = uVar5 + 1;
LAB_0108f0d8:
  puVar4 = (undefined8 *)sqlite3DbMallocRawNN(param_1,iVar2 + 0x48);
  if (puVar4 != (undefined8 *)0x0) {
    puVar4[8] = 0;
    puVar4[1] = 0;
    *puVar4 = 0;
    puVar4[3] = 0;
    puVar4[2] = 0;
    puVar4[5] = 0;
    puVar4[4] = 0;
    puVar4[7] = 0;
    puVar4[6] = 0;
    *(char *)puVar4 = (char)param_2;
    *(undefined2 *)((long)puVar4 + 0x32) = 0xffff;
    if (iVar2 == 0) {
      uVar1 = 0x20800400;
      if (local_24 != 0) {
        uVar1 = 0x10800400;
      }
      *(undefined4 *)((long)puVar4 + 4) = uVar1;
      *(int *)(puVar4 + 1) = local_24;
    }
    else {
      puVar4[1] = puVar4 + 9;
      if (uVar5 == 0) {
        len = 0;
      }
      else {
        len = (ulong)uVar5;
        memcpyFast((____u8)(puVar4 + 9),param_3,len);
      }
      *(undefined1 *)((long)(puVar4 + 9) + len) = 0;
    }
    *(undefined4 *)(puVar4 + 5) = 1;
  }
  return;
}

