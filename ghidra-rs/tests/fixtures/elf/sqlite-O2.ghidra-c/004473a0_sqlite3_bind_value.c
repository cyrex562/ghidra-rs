
undefined8 sqlite3_bind_value(long param_1,undefined8 param_2,ulong *param_3)

{
  ulong uVar1;
  byte bVar2;
  undefined8 uVar3;
  int *piVar4;
  int iVar5;
  ulong *puVar6;
  
  bVar2 = aType_70[(ushort)param_3[1] & 0x3f];
  if (bVar2 == 3) {
    uVar3 = bindText(param_1,param_2,param_3[2],(long)*(int *)((long)param_3 + 0xc),
                     0xffffffffffffffff,*(undefined1 *)((long)param_3 + 10));
    return uVar3;
  }
  iVar5 = (int)param_2;
  if (bVar2 < 4) {
    if (bVar2 == 1) {
      uVar1 = *param_3;
      uVar3 = vdbeUnbind();
      if ((int)uVar3 == 0) {
        puVar6 = (ulong *)(((long)iVar5 + -1) * 0x38 + *(long *)(param_1 + 0x88));
        if ((*(byte *)((long)puVar6 + 9) & 0x24) == 0) {
          *puVar6 = uVar1;
          *(undefined2 *)(puVar6 + 1) = 4;
        }
        else {
          vdbeReleaseAndSetInt64(puVar6,uVar1);
        }
        return 0;
      }
    }
    else {
      if (bVar2 != 2) goto LAB_00447490;
      uVar1 = *param_3;
      uVar3 = vdbeUnbind();
      if ((int)uVar3 == 0) {
        puVar6 = (ulong *)(((long)iVar5 + -1) * 0x38 + *(long *)(param_1 + 0x88));
        if ((*(byte *)((long)puVar6 + 9) & 0x24) == 0) {
          *(undefined2 *)(puVar6 + 1) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull(puVar6);
        }
        if (((~uVar1 & 0x7ff0000000000000) == 0) && ((uVar1 & 0xfffffffffffff) != 0)) {
          return 0;
        }
        *puVar6 = uVar1;
        *(undefined2 *)(puVar6 + 1) = 8;
        return 0;
      }
    }
  }
  else {
    if (bVar2 != 4) {
LAB_00447490:
      uVar3 = vdbeUnbind();
      return uVar3;
    }
    if (((ushort)param_3[1] & 0x4000) == 0) {
      uVar3 = bindText(param_1,param_2,param_3[2],(long)*(int *)((long)param_3 + 0xc),
                       0xffffffffffffffff,0);
      return uVar3;
    }
    uVar1 = *param_3;
    uVar3 = vdbeUnbind();
    if ((int)uVar3 == 0) {
      piVar4 = (int *)(((long)iVar5 + -1) * 0x38 + *(long *)(param_1 + 0x88));
      if (((*(byte *)((long)piVar4 + 9) & 0x24) != 0) || (piVar4[8] != 0)) {
        vdbeMemClear(piVar4);
      }
      piVar4[3] = 0;
      *(undefined2 *)(piVar4 + 2) = 0x4010;
      iVar5 = 0;
      if (-1 < (int)uVar1) {
        iVar5 = (int)uVar1;
      }
      *(undefined1 *)((long)piVar4 + 10) = 1;
      piVar4[4] = 0;
      piVar4[5] = 0;
      *piVar4 = iVar5;
      return 0;
    }
  }
  return uVar3;
}

