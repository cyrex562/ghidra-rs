
uint subjournalPageIfRequired(long param_1)

{
  uint uVar1;
  undefined8 *puVar2;
  long lVar3;
  undefined8 uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  long lVar8;
  long *plVar9;
  int iVar10;
  undefined4 uVar11;
  undefined8 *puVar12;
  int iVar13;
  ulong uVar14;
  long in_FS_OFFSET;
  uint local_34;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  puVar2 = *(undefined8 **)(param_1 + 0x28);
  iVar13 = *(int *)(puVar2 + 0x10);
  if (iVar13 < 1) {
LAB_004203c0:
    uVar6 = 0;
LAB_004203c3:
    if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    return uVar6;
  }
  lVar8 = puVar2[0xf];
  uVar14 = (ulong)*(uint *)(param_1 + 0x30);
  iVar10 = 0;
  puVar12 = (undefined8 *)(lVar8 + 0x10);
LAB_00420291:
  if (*(uint *)(puVar12 + 1) < (uint)uVar14) goto LAB_00420280;
  iVar5 = sqlite3BitvecTestNotNull(*puVar12,uVar14 & 0xffffffff);
  uVar6 = (uint)uVar14;
  if (iVar5 != 0) goto LAB_00420280;
  iVar5 = iVar10 + 1;
  if (iVar5 < iVar13) {
    lVar8 = (long)iVar10 * 0x38 + lVar8;
    do {
      *(undefined4 *)(lVar8 + 0x58) = 0;
      iVar5 = iVar5 + 1;
      lVar8 = lVar8 + 0x38;
    } while (iVar5 < *(int *)(puVar2 + 0x10));
  }
  if (*(char *)((long)puVar2 + 9) != '\x02') {
    plVar9 = (long *)puVar2[0xb];
    lVar8 = *plVar9;
    if (lVar8 == 0) {
      uVar11 = 0xffffffff;
      if ((*(char *)((long)puVar2 + 9) != '\x04') && (*(char *)((long)puVar2 + 0x1a) == '\0')) {
        uVar11 = DAT_004d917c;
      }
      uVar6 = sqlite3JournalOpen(*puVar2,0,plVar9,0x201e,uVar11);
      if (uVar6 != 0) goto LAB_004203c3;
      plVar9 = (long *)puVar2[0xb];
      uVar6 = *(uint *)(param_1 + 0x30);
      lVar8 = *plVar9;
    }
    lVar3 = puVar2[0x18];
    local_34 = uVar6 >> 0x18 | (uVar6 & 0xff0000) >> 8 | (uVar6 & 0xff00) << 8 | uVar6 << 0x18;
    uVar4 = *(undefined8 *)(param_1 + 8);
    uVar1 = *(uint *)((long)puVar2 + 0x3c);
    uVar6 = (**(code **)(lVar8 + 0x18))(plVar9,&local_34,4);
    if (uVar6 != 0) goto LAB_004203c3;
    uVar6 = (**(code **)(*(long *)puVar2[0xb] + 0x18))
                      ((long *)puVar2[0xb],uVar4,*(undefined4 *)(puVar2 + 0x18),
                       (lVar3 + 4) * (ulong)uVar1 + 4);
    if (uVar6 != 0) goto LAB_004203c3;
  }
  *(int *)((long)puVar2 + 0x3c) = *(int *)((long)puVar2 + 0x3c) + 1;
  if (0 < *(int *)(puVar2 + 0x10)) {
    uVar1 = *(uint *)(param_1 + 0x30);
    uVar6 = 0;
    lVar8 = 0;
    iVar13 = 0;
    do {
      if (uVar1 <= *(uint *)(puVar2[0xf] + lVar8 + 0x18)) {
        uVar7 = sqlite3BitvecSet(*(undefined8 *)(puVar2[0xf] + lVar8 + 0x10),uVar1);
        uVar6 = uVar6 | uVar7;
      }
      iVar13 = iVar13 + 1;
      lVar8 = lVar8 + 0x38;
    } while (iVar13 < *(int *)(puVar2 + 0x10));
    goto LAB_004203c3;
  }
  goto LAB_004203c0;
LAB_00420280:
  iVar10 = iVar10 + 1;
  puVar12 = puVar12 + 7;
  if (iVar13 == iVar10) goto LAB_004203c0;
  goto LAB_00420291;
}

