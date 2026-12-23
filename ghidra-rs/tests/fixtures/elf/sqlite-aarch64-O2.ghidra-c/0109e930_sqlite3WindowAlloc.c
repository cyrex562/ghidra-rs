
undefined8 *
sqlite3WindowAlloc(long *param_1,int param_2,int param_3,long param_4,int param_5,long param_6,
                  byte param_7)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  long lVar4;
  
  if (((param_3 == 0x55) && (param_5 == 0x58)) ||
     ((param_3 == 0x56 && ((param_5 == 0x58 || (param_5 == 0x55)))))) {
    sqlite3ErrorMsg(param_1,"unsupported frame specification");
LAB_0109e97c:
    if (param_6 != 0) {
      sqlite3ExprDeleteNN(*param_1,param_6);
    }
    if (param_4 != 0) {
      sqlite3ExprDeleteNN(*param_1,param_4);
    }
    puVar2 = (undefined8 *)0x0;
  }
  else {
    lVar4 = *param_1;
    if (lVar4 == 0) {
      puVar2 = (undefined8 *)sqlite3Malloc(0x90);
joined_r0x0109ea0c:
      if (puVar2 == (undefined8 *)0x0) goto LAB_0109e97c;
    }
    else {
      if (*(ushort *)(lVar4 + 0x19c) < 0x90) {
        if (*(int *)(lVar4 + 0x198) == 0) {
          *(int *)(lVar4 + 0x1ac) = *(int *)(lVar4 + 0x1ac) + 1;
        }
        else if (*(char *)(lVar4 + 99) != '\0') goto LAB_0109e97c;
LAB_0109ea74:
        puVar2 = (undefined8 *)dbMallocRawFinish(lVar4,0x90);
        goto joined_r0x0109ea0c;
      }
      puVar2 = *(undefined8 **)(lVar4 + 0x1c0);
      if (puVar2 == (undefined8 *)0x0) {
        puVar2 = *(undefined8 **)(lVar4 + 0x1b8);
        if (puVar2 == (undefined8 *)0x0) {
          *(int *)(lVar4 + 0x1b0) = *(int *)(lVar4 + 0x1b0) + 1;
          goto LAB_0109ea74;
        }
        *(undefined8 *)(lVar4 + 0x1b8) = *puVar2;
      }
      else {
        *(undefined8 *)(lVar4 + 0x1c0) = *puVar2;
      }
      *(int *)(lVar4 + 0x1a8) = *(int *)(lVar4 + 0x1a8) + 1;
    }
    iVar1 = 0x59;
    if (param_2 != 0) {
      iVar1 = param_2;
    }
    puVar2[3] = 0;
    puVar2[2] = 0;
    puVar2[5] = 0;
    puVar2[4] = 0;
    puVar2[7] = 0;
    puVar2[6] = 0;
    puVar2[9] = 0;
    puVar2[8] = 0;
    puVar2[0xb] = 0;
    puVar2[10] = 0;
    puVar2[0xd] = 0;
    puVar2[0xc] = 0;
    puVar2[0xf] = 0;
    puVar2[0xe] = 0;
    puVar2[0x11] = 0;
    puVar2[0x10] = 0;
    puVar2[1] = 0;
    *puVar2 = 0;
    *(char *)(puVar2 + 4) = (char)iVar1;
    *(char *)((long)puVar2 + 0x21) = (char)param_3;
    *(char *)((long)puVar2 + 0x22) = (char)param_5;
    if (param_7 == 0) {
      param_7 = (byte)((int)((uint)*(byte *)(*param_1 + 0x5c) << 0x1e) >> 0x1f) & 0x42;
    }
    *(byte *)((long)puVar2 + 0x24) = param_7;
    *(bool *)((long)puVar2 + 0x23) = param_2 == 0;
    uVar3 = sqlite3WindowOffsetExpr(param_1,param_6);
    puVar2[6] = uVar3;
    uVar3 = sqlite3WindowOffsetExpr(param_1,param_4);
    puVar2[5] = uVar3;
  }
  return puVar2;
}

