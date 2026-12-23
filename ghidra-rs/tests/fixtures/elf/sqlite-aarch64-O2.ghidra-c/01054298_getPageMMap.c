
undefined8 getPageMMap(long param_1,ulong param_2,long *param_3,ulong param_4)

{
  short sVar1;
  ushort uVar2;
  undefined8 uVar3;
  long lVar4;
  long lVar5;
  int iVar6;
  undefined8 *puVar7;
  long *plVar8;
  ____u8 dest;
  ulong uVar9;
  ulong uVar10;
  long local_58;
  int local_34;
  
  iVar6 = (int)param_2;
  uVar10 = (ulong)(iVar6 - 1U);
  local_34 = 0;
  if (iVar6 == 0 || iVar6 - 1U == 0) {
    if (iVar6 == 0) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xe38e,&DAT_01004379);
      return 0xb;
    }
  }
  else if ((((uint)param_4 >> 1 & 1) != 0) || (*(char *)(param_1 + 0x15) == '\x01')) {
    uVar9 = param_2;
    if (*(long *)(param_1 + 0x120) != 0) {
      param_4 = param_4 & 0xffffffff;
      uVar9 = param_2 & 0xffffffff;
      uVar3 = sqlite3WalFindFrame(*(long *)(param_1 + 0x120),param_2,&local_34);
      if ((int)uVar3 != 0) {
        *param_3 = 0;
        return uVar3;
      }
      param_2 = uVar9;
      if (local_34 != 0) goto LAB_01054304;
    }
    param_2 = uVar9 & 0xffffffff;
    local_58 = 0;
    param_4 = param_4 & 0xffffffff;
    uVar3 = (**(code **)(**(long **)(param_1 + 0x48) + 0x88))
                      (*(long **)(param_1 + 0x48),*(long *)(param_1 + 0xc0) * uVar10,
                       *(long *)(param_1 + 0xc0),&local_58);
    if (((int)uVar3 == 0) && (local_58 != 0)) {
      if (((1 < *(byte *)(param_1 + 0x15)) || (*(char *)(param_1 + 0x10) != '\0')) &&
         (lVar4 = (*DAT_01118628)(*(undefined8 *)(*(long *)(param_1 + 0x118) + 0x40),param_2,0),
         lVar4 != 0)) {
        plVar8 = *(long **)(lVar4 + 8);
        lVar5 = *(long *)(param_1 + 0x118);
        if (*plVar8 == 0) {
          plVar8 = (long *)pcacheFetchFinishWithInit(lVar5,param_2,lVar4);
          if (plVar8 == (long *)0x0) goto LAB_0105446c;
        }
        else {
          sVar1 = *(short *)((long)plVar8 + 0x36);
          *(int *)(lVar5 + 0x18) = *(int *)(lVar5 + 0x18) + 1;
          *(short *)((long)plVar8 + 0x36) = sVar1 + 1;
        }
        (**(code **)(**(long **)(param_1 + 0x48) + 0x90))
                  (*(long **)(param_1 + 0x48),*(long *)(param_1 + 0xc0) * uVar10,local_58);
        *param_3 = (long)plVar8;
        return 0;
      }
LAB_0105446c:
      lVar4 = local_58;
      dest = *(____u8 *)(param_1 + 0xa8);
      if (dest == (____u8)0x0) {
        uVar2 = *(ushort *)(param_1 + 0xb0);
        dest = (____u8)sqlite3Malloc((ulong)uVar2 + 0x48);
        if (dest == (____u8)0x0) {
          (**(code **)(**(long **)(param_1 + 0x48) + 0x90))
                    (*(long **)(param_1 + 0x48),*(long *)(param_1 + 0xc0) * uVar10,lVar4);
          *param_3 = 0;
          return 7;
        }
        fastMemset(dest,0,(ulong)uVar2 + 0x48);
        *(long *)(dest + 0x28) = param_1;
        *(____u8 *)(dest + 0x10) = dest + 0x48;
        dest[0x34] = 0x20;
        dest[0x35] = 0;
        dest[0x36] = 1;
        dest[0x37] = 0;
      }
      else {
        uVar3 = *(undefined8 *)(dest + 0x20);
        puVar7 = *(undefined8 **)(dest + 0x10);
        dest[0x20] = 0;
        dest[0x21] = 0;
        dest[0x22] = 0;
        dest[0x23] = 0;
        dest[0x24] = 0;
        dest[0x25] = 0;
        dest[0x26] = 0;
        dest[0x27] = 0;
        *(undefined8 *)(param_1 + 0xa8) = uVar3;
        *puVar7 = 0;
      }
      iVar6 = *(int *)(param_1 + 0x98);
      *(int *)(dest + 0x30) = (int)uVar9;
      *(long *)(dest + 8) = lVar4;
      *param_3 = (long)dest;
      *(int *)(param_1 + 0x98) = iVar6 + 1;
      return 0;
    }
    if ((int)uVar3 != 0) {
      *param_3 = 0;
      return uVar3;
    }
  }
LAB_01054304:
  uVar3 = getPageNormal(param_1,param_2,param_3,param_4);
  return uVar3;
}

