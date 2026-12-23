
/* WARNING: Type propagation algorithm not settling */

void whereLoopClearUnion(long param_1,long param_2)

{
  uint uVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  
  uVar1 = *(uint *)(param_2 + 0x28);
  if ((uVar1 & 0x4400) == 0) {
    return;
  }
  if (((uVar1 >> 10 & 1) != 0) && (*(char *)(param_2 + 0x1c) != '\0')) {
    lVar4 = *(long *)(param_2 + 0x20);
    if (lVar4 != 0) {
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(lVar4);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(lVar4);
    }
    *(undefined1 *)(param_2 + 0x1c) = 0;
    goto LAB_010ce1b4;
  }
  if ((uVar1 >> 0xe & 1) == 0) {
    return;
  }
  puVar5 = *(undefined8 **)(param_2 + 0x20);
  if (puVar5 == (undefined8 *)0x0) {
    return;
  }
  puVar6 = (undefined8 *)puVar5[4];
  if (puVar6 == (undefined8 *)0x0) {
LAB_010ce0f8:
    if (param_1 != 0) {
      lVar4 = *(long *)(param_1 + 0x2f8);
      goto joined_r0x010ce06c;
    }
  }
  else {
    if (param_1 == 0) {
LAB_010ce098:
      if (sqlite3Config != 0) {
        iVar2 = (*DAT_01118580)(puVar6);
        sqlite3Stat = sqlite3Stat - iVar2;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(puVar6);
      puVar5 = *(undefined8 **)(param_2 + 0x20);
      goto LAB_010ce0f8;
    }
    if (*(long *)(param_1 + 0x2f8) == 0) {
      if (*(undefined8 **)(param_1 + 0x1e8) <= puVar6) goto LAB_010ce098;
      if (puVar6 < *(undefined8 **)(param_1 + 0x1d8)) {
        if (puVar6 < *(undefined8 **)(param_1 + 0x1e0)) goto LAB_010ce098;
        uVar3 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar6;
      }
      else {
        uVar3 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar6;
      }
      *puVar6 = uVar3;
      puVar5 = *(undefined8 **)(param_2 + 0x20);
      lVar4 = *(long *)(param_1 + 0x2f8);
    }
    else {
      measureAllocationSize(param_1,puVar6);
      puVar5 = *(undefined8 **)(param_2 + 0x20);
      lVar4 = *(long *)(param_1 + 0x2f8);
    }
joined_r0x010ce06c:
    if (lVar4 != 0) {
      measureAllocationSize(param_1,puVar5);
      goto LAB_010ce1b4;
    }
    if (puVar5 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= puVar5) {
        uVar3 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar5;
        *puVar5 = uVar3;
        goto LAB_010ce1b4;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar5) {
        uVar3 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar5;
        *puVar5 = uVar3;
        goto LAB_010ce1b4;
      }
    }
  }
  if (puVar5 != (undefined8 *)0x0) {
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(puVar5);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar5);
  }
LAB_010ce1b4:
  *(undefined8 *)(param_2 + 0x20) = 0;
  return;
}

