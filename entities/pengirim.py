
import json
import secrets

from crypto import aes256, fahe2, mac, quantization
from entities.messages import EncryptedBatch, EncryptedRecord, flag_label, value_label
from entities.timing import stage

IDENTITY_COLUMNS = ("uniquepid", "gender", "ethnicity")
RECORD_ID_COLUMN = "patientunitstayid"


def is_missing(value) -> bool:
    return value is None or (isinstance(value, str) and value.strip() == "") \
        or (isinstance(value, float) and value != value)          # NaN


def encode_clinical(records: list[dict], column: str, sigma) -> tuple[list[int], list[int]]:
    xs, ds = [], []
    for record in records:
        raw = record.get(column)
        if is_missing(raw):
            xs.append(0)
            ds.append(0)
        else:
            xs.append(quantization.quantize(raw, sigma))
            ds.append(1)
    return xs, ds


class Pengirim:
    def __init__(self, fahe2_key: fahe2.FAHE2Key, mac_key: mac.MACKey, aes_key: bytes | None = None):
        self._fahe2_key = fahe2_key
        self._mac_key = mac_key
        self._aes_key = aes_key or secrets.token_bytes(aes256.KEY_SIZE_BYTES)

    def encrypt_identity(self, record: dict) -> bytes:
        identity = {col: record.get(col) for col in IDENTITY_COLUMNS}
        return aes256.encrypt(json.dumps(identity).encode(), self._aes_key)

    def decrypt_identity(self, identity_ct: bytes) -> dict:
        return json.loads(aes256.decrypt(identity_ct, self._aes_key))

    def prepare_batch(self, records: list[dict], column: str, sigma, dataset_id: str,
                      timings: dict | None = None) -> EncryptedBatch:
        ids = [str(r[RECORD_ID_COLUMN]) for r in records]

        with stage(timings, "enkripsi_aes"):
            identity_cts = [self.encrypt_identity(r) for r in records]
        with stage(timings, "kuantisasi"):
            xs, ds = encode_clinical(records, column, sigma)
        with stage(timings, "enkripsi_aditif"):
            value_cts = [fahe2.encrypt(x, self._fahe2_key) for x in xs]
            flag_cts = [fahe2.encrypt(d, self._fahe2_key) for d in ds]
        with stage(timings, "tag_mac"):
            value_tags = [mac.auth(self._mac_key, dataset_id, value_label(column, i), c)
                          for i, c in zip(ids, value_cts)]
            flag_tags = [mac.auth(self._mac_key, dataset_id, flag_label(column, i), c)
                         for i, c in zip(ids, flag_cts)]

        batch = EncryptedBatch(dataset_id=dataset_id, column=column, sigma=str(sigma))
        batch.records = [EncryptedRecord(*row) for row in
                         zip(ids, identity_cts, value_cts, value_tags, flag_cts, flag_tags)]
        return batch