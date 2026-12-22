
void sqlite3BtreePayloadChecked(char *param_1)

{
  if (*param_1 == '\0') {
    accessPayload();
    return;
  }
  accessPayloadChecked();
  return;
}

