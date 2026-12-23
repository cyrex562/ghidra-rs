
void addModuleArgument(long *param_1,undefined8 *param_2,undefined8 *param_3)

{
  ulong uVar1;
  int iVar2;
  ulong uVar3;
  undefined8 uVar4;
  long lVar5;
  
  lVar5 = *param_1;
  uVar1 = (long)*(int *)(param_2 + 8) * 8 + 0x10;
  if (*(int *)(lVar5 + 0x90) <= *(int *)(param_2 + 8) + 3) {
    sqlite3ErrorMsg(param_1,"too many columns on %s",*param_2);
  }
  uVar3 = param_2[9];
  if (uVar3 == 0) {
    uVar3 = sqlite3DbMallocRawNN(lVar5,uVar1);
    if (uVar3 != 0) goto LAB_0108296c;
LAB_01082994:
    if (param_3 != (undefined8 *)0x0) {
      if (*(long *)(lVar5 + 0x2f8) != 0) {
        measureAllocationSize(lVar5,param_3);
        return;
      }
      if (*(undefined8 **)(lVar5 + 0x1e8) <= param_3) {
LAB_010829dc:
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(param_3);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
                    /* WARNING: Could not recover jumptable at 0x01082a30. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (*DAT_01118570)(param_3);
        return;
      }
      if (param_3 < *(undefined8 **)(lVar5 + 0x1d8)) {
        if (param_3 < *(undefined8 **)(lVar5 + 0x1e0)) goto LAB_010829dc;
        uVar4 = *(undefined8 *)(lVar5 + 0x1c0);
        *(undefined8 **)(lVar5 + 0x1c0) = param_3;
        *param_3 = uVar4;
      }
      else {
        uVar4 = *(undefined8 *)(lVar5 + 0x1d0);
        *(undefined8 **)(lVar5 + 0x1d0) = param_3;
        *param_3 = uVar4;
      }
    }
  }
  else {
    if (uVar3 < *(ulong *)(lVar5 + 0x1e8)) {
      if (uVar3 < *(ulong *)(lVar5 + 0x1d8)) {
        if ((uVar3 < *(ulong *)(lVar5 + 0x1e0)) || (*(ushort *)(lVar5 + 0x19e) < uVar1))
        goto LAB_01082958;
      }
      else if (0x80 < uVar1) goto LAB_01082958;
    }
    else {
LAB_01082958:
      uVar3 = dbReallocFinish(lVar5,uVar3,uVar1);
      if (uVar3 == 0) goto LAB_01082994;
    }
LAB_0108296c:
    iVar2 = *(int *)(param_2 + 8);
    lVar5 = (long)iVar2 + 1;
    *(int *)(param_2 + 8) = (int)lVar5;
    *(undefined8 **)(uVar3 + (long)iVar2 * 8) = param_3;
    *(undefined8 *)(uVar3 + lVar5 * 8) = 0;
    param_2[9] = uVar3;
  }
  return;
}

