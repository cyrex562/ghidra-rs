
void unixDeviceCharacteristics(long param_1)

{
  if (*(int *)(param_1 + 0x70) == 0) {
    if ((*(byte *)(param_1 + 0x1e) & 0x10) != 0) {
      *(uint *)(param_1 + 0x74) = *(uint *)(param_1 + 0x74) | 0x1000;
    }
    *(undefined4 *)(param_1 + 0x70) = 0x1000;
  }
  return;
}

