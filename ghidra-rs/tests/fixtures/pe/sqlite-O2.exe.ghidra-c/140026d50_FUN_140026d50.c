
void FUN_140026d50(longlong param_1)

{
  longlong lVar1;
  longlong *plVar2;
  int iVar3;
  ulonglong uVar4;
  code *pcVar5;
  bool bVar6;
  
  FUN_140027dd0(*(longlong *)(param_1 + 0x40));
  *(undefined8 *)(param_1 + 0x40) = 0;
  FUN_140028c50(param_1);
  lVar1 = *(longlong *)(param_1 + 0x120);
  if (lVar1 == 0) {
    if (*(char *)(param_1 + 8) == '\0') {
      if (((**(longlong **)(param_1 + 0x48) == 0) ||
          (uVar4 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x60))(), (uVar4 & 0x800) == 0))
         || ((*(byte *)(param_1 + 9) & 5) != 1)) {
        plVar2 = *(longlong **)(param_1 + 0x50);
        if (*plVar2 != 0) {
          (**(code **)(*plVar2 + 8))(plVar2);
          *plVar2 = 0;
        }
      }
      if (**(longlong **)(param_1 + 0x48) == 0) {
        *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
      }
      else {
        bVar6 = true;
        if (*(char *)(param_1 + 0x11) == '\0') {
          iVar3 = (**(code **)(**(longlong **)(param_1 + 0x48) + 0x40))();
          bVar6 = iVar3 == 0;
        }
        if (*(char *)(param_1 + 0x16) != '\x05') {
          *(undefined1 *)(param_1 + 0x16) = 0;
        }
        *(undefined1 *)(param_1 + 0x17) = *(undefined1 *)(param_1 + 0x10);
        if ((!bVar6) && (*(char *)(param_1 + 0x15) == '\x06')) {
          *(undefined1 *)(param_1 + 0x16) = 5;
        }
      }
      goto LAB_140026de5;
    }
  }
  else {
    if (*(char *)(lVar1 + 0x40) != '\0') {
      if (*(char *)(lVar1 + 0x3f) == '\0') {
        (**(code **)(**(longlong **)(lVar1 + 8) + 0x70))(*(longlong **)(lVar1 + 8),0,1,9);
      }
      *(undefined1 *)(lVar1 + 0x40) = 0;
      *(undefined4 *)(lVar1 + 0x7c) = 0;
      *(undefined1 *)(lVar1 + 0x43) = 0;
    }
    if (-1 < (short)*(ushort *)(lVar1 + 0x3c)) {
      if (*(char *)(lVar1 + 0x3f) == '\0') {
        (**(code **)(**(longlong **)(lVar1 + 8) + 0x70))
                  (*(longlong **)(lVar1 + 8),*(ushort *)(lVar1 + 0x3c) + 3,1,5);
      }
      *(undefined2 *)(lVar1 + 0x3c) = 0xffff;
    }
LAB_140026de5:
    *(undefined1 *)(param_1 + 0x15) = 0;
  }
  if (*(int *)(param_1 + 0x30) == 0) goto LAB_140026ea5;
  if (*(char *)(param_1 + 0x10) == '\0') {
    *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
    for (lVar1 = *(longlong *)(param_1 + 0x70); lVar1 != 0; lVar1 = *(longlong *)(lVar1 + 0x40)) {
      *(undefined4 *)(lVar1 + 0x18) = 1;
    }
    bVar6 = false;
    FUN_140028b40(*(undefined8 **)(param_1 + 0x118),0);
    *(undefined1 *)(param_1 + 0x17) = 0;
  }
  else {
    bVar6 = **(longlong **)(param_1 + 0x50) == 0;
  }
  *(bool *)(param_1 + 0x15) = bVar6;
  if (*(char *)(param_1 + 0x1b) == '\0') {
    *(undefined4 *)(param_1 + 0x30) = 0;
LAB_140026e9b:
    pcVar5 = FUN_140026150;
  }
  else {
    (**(code **)(**(longlong **)(param_1 + 0x48) + 0x90))(*(longlong **)(param_1 + 0x48),0,0);
    *(undefined4 *)(param_1 + 0x30) = 0;
    if (*(char *)(param_1 + 0x1b) == '\0') goto LAB_140026e9b;
    pcVar5 = FUN_140025ef0;
  }
  *(code **)(param_1 + 0x108) = pcVar5;
LAB_140026ea5:
  *(undefined1 *)(param_1 + 0x18) = 0;
  *(undefined8 *)(param_1 + 0x60) = 0;
  *(undefined8 *)(param_1 + 0x68) = 0;
  return;
}

