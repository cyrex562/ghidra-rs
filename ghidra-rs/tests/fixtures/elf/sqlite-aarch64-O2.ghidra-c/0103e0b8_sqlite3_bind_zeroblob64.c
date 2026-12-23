
undefined8 sqlite3_bind_zeroblob64(long *param_1,int param_2,ulong param_3)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  long lVar4;
  
  lVar2 = *param_1;
  if ((ulong)(long)*(int *)(lVar2 + 0x88) < param_3) {
    iVar1 = 0x12;
  }
  else {
    iVar1 = vdbeUnbind(param_1);
    if (iVar1 == 0) {
      lVar4 = param_1[0x11] + (long)param_2 * 0x38;
      if (((*(ushort *)(lVar4 + -0x30) & 0x2400) != 0) || (*(int *)(lVar4 + -0x18) != 0)) {
        vdbeMemClear(lVar4 + -0x38);
      }
      *(undefined4 *)(lVar4 + -0x2c) = 0;
      *(undefined8 *)(lVar4 + -0x28) = 0;
      *(uint *)(lVar4 + -0x38) = (uint)param_3 & ((int)(uint)param_3 >> 0x1f ^ 0xffffffffU);
      lVar2 = *param_1;
      *(undefined2 *)(lVar4 + -0x30) = 0x4010;
      *(undefined1 *)(lVar4 + -0x2e) = 1;
      if (*(char *)(lVar2 + 99) == '\0') {
        return 0;
      }
      iVar1 = 0;
    }
    else {
      lVar2 = *param_1;
    }
  }
  uVar3 = apiHandleError(lVar2,iVar1);
  return uVar3;
}

