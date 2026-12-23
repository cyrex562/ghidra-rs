
ulong sqlite3_bind_value(long *param_1,undefined8 param_2,double *param_3)

{
  byte bVar1;
  uint uVar2;
  int iVar3;
  ulong uVar4;
  long lVar5;
  double dVar6;
  
  bVar1 = sqlite3_value_type_aType[(ulong)*(ushort *)(param_3 + 1) & 0x3f];
  iVar3 = (int)param_2;
  if (bVar1 < 3) {
    if (bVar1 != 1) {
      if (bVar1 == 2) {
        dVar6 = *param_3;
        uVar4 = vdbeUnbind();
        if ((int)uVar4 != 0) {
          return uVar4;
        }
        lVar5 = param_1[0x11] + (long)iVar3 * 0x38;
        if ((*(ushort *)(lVar5 + -0x30) & 0x2400) == 0) {
          *(undefined2 *)(lVar5 + -0x30) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull(lVar5 + -0x38);
        }
        if (NAN(dVar6)) {
          return 0;
        }
        *(double *)(lVar5 + -0x38) = dVar6;
        *(undefined2 *)(lVar5 + -0x30) = 8;
        return 0;
      }
LAB_0103df00:
      uVar4 = vdbeUnbind();
      return uVar4;
    }
    dVar6 = *param_3;
    uVar4 = vdbeUnbind();
    if ((int)uVar4 != 0) {
      return uVar4;
    }
    lVar5 = param_1[0x11] + (long)iVar3 * 0x38;
    if ((*(ushort *)(lVar5 + -0x30) & 0x2400) == 0) {
      *(double *)(lVar5 + -0x38) = dVar6;
      *(undefined2 *)(lVar5 + -0x30) = 4;
      return 0;
    }
    vdbeReleaseAndSetInt64(lVar5 + -0x38,dVar6);
  }
  else {
    if (bVar1 == 3) {
      uVar4 = bindText(param_1,param_2,param_3[2],(long)(int)*(uint *)((long)param_3 + 0xc),
                       0xffffffffffffffff,*(undefined1 *)((long)param_3 + 10));
      return uVar4;
    }
    if (bVar1 != 4) goto LAB_0103df00;
    if ((*(ushort *)(param_3 + 1) >> 0xe & 1) != 0) {
      uVar2 = *(uint *)param_3;
      uVar4 = vdbeUnbind();
      if ((int)uVar4 != 0) {
        return uVar4;
      }
      lVar5 = param_1[0x11] + (long)iVar3 * 0x38;
      if (((*(ushort *)(lVar5 + -0x30) & 0x2400) != 0) || (*(int *)(lVar5 + -0x18) != 0)) {
        vdbeMemClear(lVar5 + -0x38);
      }
      *(undefined2 *)(lVar5 + -0x30) = 0x4010;
      *(undefined4 *)(lVar5 + -0x2c) = 0;
      *(uint *)(lVar5 + -0x38) = uVar2 & ((int)uVar2 >> 0x1f ^ 0xffffffffU);
      *(undefined1 *)(lVar5 + -0x2e) = 1;
      *(undefined8 *)(lVar5 + -0x28) = 0;
      return 0;
    }
    dVar6 = param_3[2];
    uVar2 = *(uint *)((long)param_3 + 0xc);
    uVar4 = vdbeUnbind();
    if ((int)uVar4 != 0) {
      return uVar4;
    }
    if (dVar6 != 0.0) {
      uVar4 = sqlite3VdbeMemSetStr
                        (param_1[0x11] + (long)iVar3 * 0x38 + -0x38,dVar6,(long)(int)uVar2,0,
                         0xffffffffffffffff);
      if ((int)uVar4 == 0) {
        return uVar4;
      }
      lVar5 = *param_1;
      *(int *)(lVar5 + 0x50) = (int)uVar4;
      sqlite3ErrorFinish(lVar5,uVar4 & 0xffffffff);
      uVar4 = apiHandleError(*param_1,uVar4 & 0xffffffff);
      return uVar4;
    }
  }
  return 0;
}

