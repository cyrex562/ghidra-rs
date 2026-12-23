
int pager_incr_changecounter(long param_1)

{
  int iVar1;
  uint uVar2;
  ushort uVar3;
  int iVar4;
  undefined8 uVar5;
  long *plVar6;
  long lVar7;
  code *pcVar8;
  long lVar9;
  undefined8 uVar10;
  long lVar11;
  long local_28;
  
  if ((*(char *)(param_1 + 0x17) != '\0') || (*(int *)(param_1 + 0x20) == 0)) {
    return 0;
  }
  iVar4 = (**(code **)(param_1 + 0x108))(param_1,1,&local_28,0);
  if (iVar4 == 0) {
    lVar7 = *(long *)(local_28 + 0x28);
    if (((*(ushort *)(local_28 + 0x34) >> 2 & 1) == 0) ||
       (*(uint *)(lVar7 + 0x20) < *(uint *)(local_28 + 0x30))) {
      iVar4 = *(int *)(lVar7 + 0x30);
      if (iVar4 != 0) {
        uVar3 = *(ushort *)(local_28 + 0x34);
        goto joined_r0x0105b1ec;
      }
      if (*(uint *)(lVar7 + 0xc0) < *(uint *)(lVar7 + 0xb8)) {
        iVar4 = pagerWriteLargeSector();
      }
      else {
        iVar4 = pager_write();
      }
LAB_0105b274:
      if (iVar4 != 0) goto LAB_0105b1ac;
      if (local_28 != 0) goto LAB_0105b284;
    }
    else {
      if (*(int *)(lVar7 + 0x80) != 0) {
        iVar4 = subjournalPageIfRequired();
        goto LAB_0105b274;
      }
LAB_0105b284:
      uVar2 = *(uint *)(*(long *)(local_28 + 0x28) + 0x88);
      uVar2 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
      uVar2 = (uVar2 >> 0x10 | uVar2 << 0x10) + 1;
      uVar2 = (uVar2 & 0xff00ff00) >> 8 | (uVar2 & 0xff00ff) << 8;
      uVar2 = uVar2 >> 0x10 | uVar2 << 0x10;
      *(uint *)(*(long *)(local_28 + 8) + 0x18) = uVar2;
      *(uint *)(*(long *)(local_28 + 8) + 0x5c) = uVar2;
      *(undefined4 *)(*(long *)(local_28 + 8) + 0x60) = 0x48572e00;
    }
    iVar4 = 0;
    *(undefined1 *)(param_1 + 0x17) = 1;
  }
LAB_0105b1ac:
  if (local_28 == 0) {
    return iVar4;
  }
  uVar3 = *(ushort *)(local_28 + 0x34);
joined_r0x0105b1ec:
  if ((uVar3 >> 5 & 1) == 0) {
    sqlite3PcacheRelease();
  }
  else {
    lVar7 = *(long *)(local_28 + 0x28);
    iVar1 = *(int *)(local_28 + 0x30);
    uVar5 = *(undefined8 *)(local_28 + 8);
    lVar9 = *(long *)(lVar7 + 0xc0);
    plVar6 = *(long **)(lVar7 + 0x48);
    lVar11 = *plVar6;
    uVar10 = *(undefined8 *)(lVar7 + 0xa8);
    *(int *)(lVar7 + 0x98) = *(int *)(lVar7 + 0x98) + -1;
    pcVar8 = *(code **)(lVar11 + 0x90);
    *(long *)(lVar7 + 0xa8) = local_28;
    *(undefined8 *)(local_28 + 0x20) = uVar10;
    (*pcVar8)(plVar6,lVar9 * (ulong)(iVar1 - 1),uVar5);
  }
  return iVar4;
}

