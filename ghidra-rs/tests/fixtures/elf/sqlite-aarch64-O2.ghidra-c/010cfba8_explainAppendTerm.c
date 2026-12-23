
void explainAppendTerm(long param_1,long param_2,uint param_3,uint param_4,int param_5,
                      undefined1 *param_6)

{
  uint uVar1;
  undefined4 *puVar2;
  uint uVar3;
  short sVar4;
  bool bVar5;
  usize uVar6;
  uint uVar7;
  long lVar8;
  int iVar9;
  long lVar10;
  c_char *pcVar11;
  
  if (param_5 == 0) {
LAB_010cfc14:
    if (1 < param_3) goto LAB_010cfc1c;
LAB_010cfc60:
    if (param_3 != 0) goto LAB_010cfc80;
    bVar5 = true;
  }
  else {
    uVar7 = *(uint *)(param_1 + 0x18);
    uVar1 = uVar7 + 5;
    if (uVar1 < *(uint *)(param_1 + 0x10)) {
      *(uint *)(param_1 + 0x18) = uVar1;
      puVar2 = (undefined4 *)(*(long *)(param_1 + 8) + (ulong)uVar7);
      *(undefined1 *)(puVar2 + 1) = 0x20;
      *puVar2 = 0x444e4120;
      goto LAB_010cfc14;
    }
    enlargeAndAppend(param_1," AND ",5);
    if (param_3 < 2) goto LAB_010cfc60;
LAB_010cfc1c:
    uVar7 = *(uint *)(param_1 + 0x18);
    uVar1 = uVar7 + 1;
    if (uVar1 < *(uint *)(param_1 + 0x10)) {
      *(uint *)(param_1 + 0x18) = uVar1;
      *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x28;
    }
    else {
      enlargeAndAppend(param_1,&DAT_01005736,1);
    }
LAB_010cfc80:
    sVar4 = *(short *)(*(long *)(param_2 + 8) + (ulong)param_4 * 2);
    if (sVar4 == -2) {
      pcVar11 = &DAT_01004a83;
LAB_010cfcd0:
      uVar6 = strlen(pcVar11);
      uVar3 = *(uint *)(param_1 + 0x18);
      uVar7 = (uint)uVar6 & 0x3fffffff;
      uVar1 = uVar7 + uVar3;
      if (uVar1 < *(uint *)(param_1 + 0x10)) {
        if ((uVar6 & 0x3fffffff) != 0) {
          *(uint *)(param_1 + 0x18) = uVar1;
          memcpyFast((____u8)(*(long *)(param_1 + 8) + (ulong)uVar3),pcVar11,uVar6 & 0x3fffffff);
        }
      }
      else {
LAB_010cfd2c:
        enlargeAndAppend(param_1,pcVar11,uVar7);
      }
    }
    else {
      if (sVar4 == -1) {
        pcVar11 = (c_char *)0x1003945;
        goto LAB_010cfcd0;
      }
      pcVar11 = *(c_char **)(*(long *)(*(long *)(param_2 + 0x18) + 8) + (long)sVar4 * 0x10);
      if (pcVar11 != (c_char *)0x0) goto LAB_010cfcd0;
      if (*(uint *)(param_1 + 0x10) <= *(uint *)(param_1 + 0x18)) {
        pcVar11 = (c_char *)0x0;
        uVar7 = 0;
        goto LAB_010cfd2c;
      }
    }
    if (param_3 != 1) {
      lVar8 = (ulong)param_4 * 2;
      lVar10 = (ulong)param_3 - 1;
      do {
        lVar8 = lVar8 + 2;
        uVar7 = *(uint *)(param_1 + 0x18);
        uVar1 = uVar7 + 1;
        if (uVar1 < *(uint *)(param_1 + 0x10)) {
          *(uint *)(param_1 + 0x18) = uVar1;
          *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x2c;
        }
        else {
          enlargeAndAppend(param_1,&DAT_010050e8,1);
        }
        sVar4 = *(short *)(*(long *)(param_2 + 8) + lVar8);
        if (sVar4 == -2) {
          pcVar11 = &DAT_01004a83;
LAB_010cfe0c:
          uVar6 = strlen(pcVar11);
          uVar3 = *(uint *)(param_1 + 0x18);
          uVar7 = (uint)uVar6 & 0x3fffffff;
          uVar1 = uVar7 + uVar3;
          if (uVar1 < *(uint *)(param_1 + 0x10)) {
            if ((uVar6 & 0x3fffffff) != 0) {
              *(uint *)(param_1 + 0x18) = uVar1;
              memcpyFast((____u8)(*(long *)(param_1 + 8) + (ulong)uVar3),pcVar11,uVar6 & 0x3fffffff)
              ;
            }
          }
          else {
LAB_010cfd7c:
            enlargeAndAppend(param_1,pcVar11,uVar7);
          }
        }
        else {
          if (sVar4 == -1) {
            pcVar11 = (c_char *)0x1003945;
            goto LAB_010cfe0c;
          }
          pcVar11 = *(c_char **)(*(long *)(*(long *)(param_2 + 0x18) + 8) + (long)sVar4 * 0x10);
          if (pcVar11 != (c_char *)0x0) goto LAB_010cfe0c;
          if (*(uint *)(param_1 + 0x10) <= *(uint *)(param_1 + 0x18)) {
            pcVar11 = (c_char *)0x0;
            uVar7 = 0;
            goto LAB_010cfd7c;
          }
        }
        lVar10 = lVar10 + -1;
      } while (lVar10 != 0);
      if (1 < param_3) {
        uVar7 = *(uint *)(param_1 + 0x18);
        uVar1 = uVar7 + 1;
        if (uVar1 < *(uint *)(param_1 + 0x10)) {
          *(uint *)(param_1 + 0x18) = uVar1;
          *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x29;
        }
        else {
          enlargeAndAppend(param_1,&DAT_01005733,1);
        }
        uVar7 = *(uint *)(param_1 + 0x18);
        uVar1 = uVar7 + 1;
        if (uVar1 < *(uint *)(param_1 + 0x10)) {
          *(uint *)(param_1 + 0x18) = uVar1;
          *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = *param_6;
        }
        else {
          enlargeAndAppend(param_1,param_6,1);
        }
        uVar7 = *(uint *)(param_1 + 0x18);
        uVar1 = uVar7 + 1;
        if (uVar1 < *(uint *)(param_1 + 0x10)) {
          *(uint *)(param_1 + 0x18) = uVar1;
          *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x28;
        }
        else {
          enlargeAndAppend(param_1,&DAT_01005736,1);
        }
        goto LAB_010cff74;
      }
    }
    bVar5 = false;
  }
  uVar7 = *(uint *)(param_1 + 0x18);
  uVar1 = uVar7 + 1;
  if (uVar1 < *(uint *)(param_1 + 0x10)) {
    *(uint *)(param_1 + 0x18) = uVar1;
    *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = *param_6;
  }
  else {
    enlargeAndAppend(param_1,param_6,1);
  }
  if (bVar5) {
    return;
  }
LAB_010cff74:
  uVar7 = *(uint *)(param_1 + 0x18);
  uVar1 = uVar7 + 1;
  if (uVar1 < *(uint *)(param_1 + 0x10)) {
    *(uint *)(param_1 + 0x18) = uVar1;
    *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x3f;
  }
  else {
    enlargeAndAppend(param_1,&DAT_01007bec,1);
  }
  if (param_3 != 1) {
    iVar9 = param_3 - 1;
    do {
      while( true ) {
        uVar7 = *(uint *)(param_1 + 0x18);
        uVar1 = uVar7 + 1;
        if (uVar1 < *(uint *)(param_1 + 0x10)) {
          *(uint *)(param_1 + 0x18) = uVar1;
          *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x2c;
        }
        else {
          enlargeAndAppend(param_1,&DAT_010050e8,1);
        }
        uVar7 = *(uint *)(param_1 + 0x18);
        uVar1 = uVar7 + 1;
        if (uVar1 < *(uint *)(param_1 + 0x10)) break;
        enlargeAndAppend(param_1,&DAT_01007bec,1);
        iVar9 = iVar9 + -1;
        if (iVar9 == 0) goto LAB_010d0050;
      }
      *(uint *)(param_1 + 0x18) = uVar1;
      *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x3f;
      iVar9 = iVar9 + -1;
    } while (iVar9 != 0);
LAB_010d0050:
    if (1 < param_3) {
      uVar7 = *(uint *)(param_1 + 0x18);
      uVar1 = uVar7 + 1;
      if (*(uint *)(param_1 + 0x10) <= uVar1) {
        enlargeAndAppend(param_1,&DAT_01005733,1);
        return;
      }
      *(uint *)(param_1 + 0x18) = uVar1;
      *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar7) = 0x29;
    }
  }
  return;
}

