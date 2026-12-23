
void sqlite3VdbeClearObject(long param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  
  releaseMemArray(*(undefined8 *)(param_2 + 0xa0),(ulong)*(ushort *)(param_2 + 200) << 1);
  puVar3 = *(undefined8 **)(param_2 + 0x120);
joined_r0x01030d2c:
  if (puVar3 == (undefined8 *)0x0) goto LAB_01030dfc;
  puVar4 = (undefined8 *)puVar3[5];
  vdbeFreeOpArray(param_1,*puVar3,*(undefined4 *)(puVar3 + 1));
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar3);
      puVar3 = puVar4;
      goto joined_r0x01030d2c;
    }
    if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_01030da0;
    if (*(undefined8 **)(param_1 + 0x1d8) <= puVar3) {
      uVar2 = *(undefined8 *)(param_1 + 0x1d0);
      *(undefined8 **)(param_1 + 0x1d0) = puVar3;
      *puVar3 = uVar2;
      puVar3 = puVar4;
      goto joined_r0x01030d2c;
    }
    if (*(undefined8 **)(param_1 + 0x1e0) <= puVar3) {
      uVar2 = *(undefined8 *)(param_1 + 0x1c0);
      *(undefined8 **)(param_1 + 0x1c0) = puVar3;
      *puVar3 = uVar2;
      puVar3 = puVar4;
      goto joined_r0x01030d2c;
    }
  }
LAB_01030da0:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar3);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar3);
  puVar3 = puVar4;
  goto joined_r0x01030d2c;
LAB_01030dfc:
  if (*(int *)(param_2 + 0x24) != 0x16bceaa5) {
    releaseMemArray(*(undefined8 *)(param_2 + 0x88),(long)*(short *)(param_2 + 0x20));
    puVar3 = *(undefined8 **)(param_2 + 0xb8);
    if (puVar3 != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_01030e64:
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(puVar3);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar3);
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_01030e64;
        if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01030e64;
          uVar2 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar3;
          *puVar3 = uVar2;
        }
        else {
          uVar2 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar3;
          *puVar3 = uVar2;
        }
      }
      else {
        measureAllocationSize(param_1,puVar3);
      }
    }
    puVar3 = *(undefined8 **)(param_2 + 0x100);
    if (puVar3 != (undefined8 *)0x0) {
      if (param_1 == 0) {
LAB_01030ef8:
        if (sqlite3Config != 0) {
          iVar1 = (*DAT_01118580)(puVar3);
          sqlite3Stat = sqlite3Stat - iVar1;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar3);
      }
      else if (*(long *)(param_1 + 0x2f8) == 0) {
        if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_01030ef8;
        if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
          if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01030ef8;
          uVar2 = *(undefined8 *)(param_1 + 0x1c0);
          *(undefined8 **)(param_1 + 0x1c0) = puVar3;
          *puVar3 = uVar2;
        }
        else {
          uVar2 = *(undefined8 *)(param_1 + 0x1d0);
          *(undefined8 **)(param_1 + 0x1d0) = puVar3;
          *puVar3 = uVar2;
        }
      }
      else {
        measureAllocationSize(param_1,puVar3);
      }
    }
  }
  vdbeFreeOpArray(param_1,*(undefined8 *)(param_2 + 0x90),*(undefined4 *)(param_2 + 0x98));
  puVar3 = *(undefined8 **)(param_2 + 0xa0);
  if (puVar3 != (undefined8 *)0x0) {
    if (param_1 == 0) {
LAB_01030f9c:
      if (sqlite3Config != 0) {
        iVar1 = (*DAT_01118580)(puVar3);
        sqlite3Stat = sqlite3Stat - iVar1;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar3);
    }
    else if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar3) goto LAB_01030f9c;
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01030f9c;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar3;
        *puVar3 = uVar2;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar3;
        *puVar3 = uVar2;
      }
    }
    else {
      measureAllocationSize(param_1,puVar3);
    }
  }
  puVar3 = *(undefined8 **)(param_2 + 0xf8);
  if (puVar3 == (undefined8 *)0x0) {
    return;
  }
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar3);
      return;
    }
    if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (puVar3 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar3 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_01031040;
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar3;
      }
      else {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar3;
      }
      *puVar3 = uVar2;
      return;
    }
  }
LAB_01031040:
  if (sqlite3Config != 0) {
    iVar1 = (*DAT_01118580)(puVar3);
    sqlite3Stat = sqlite3Stat - iVar1;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0103109c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(puVar3);
  return;
}

