package crypto.chacha20poly1305

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import com.google.crypto.tink.Aead
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.ChaCha20Poly1305KeyManager
import com.google.crypto.tink.aead.ChaCha20Poly1305Parameters
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.subtle.{ChaCha20Poly1305 => TinkSubtleChaCha20Poly1305}
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.AEAD
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.modes.{ChaCha20Poly1305 => BcChaCha20Poly1305}
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.conscrypt.Conscrypt
import tsec.cipher.symmetric.AAD
import tsec.cipher.symmetric.PlainText
import tsec.cipher.symmetric.bouncy.ChaCha20Poly1305

object ChaCha20Poly1305Samples {
  private val plaintext: Array[Byte] = "hello chacha20-poly1305".getBytes(StandardCharsets.UTF_8)
  private val associatedData: Array[Byte] = "header".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def chacha20poly1305WithJca(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("ChaCha20")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("ChaCha20-Poly1305")
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(12)))
    cipher.updateAAD(associatedData)
    cipher.doFinal(plaintext)
  }

  def chacha20poly1305WithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val key = KeyGenerator.getInstance("CHACHA20-POLY1305", "BC").generateKey()
    val cipher = Cipher.getInstance("ChaCha20-Poly1305", new BouncyCastleProvider())
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(12)))
    cipher.updateAAD(associatedData)
    cipher.doFinal(plaintext)
  }

  def chacha20poly1305WithConscrypt(): Unit = {
    val key = new SecretKeySpec(randomBytes(32), "ChaCha20")
    val cipher = Cipher.getInstance("ChaCha20/Poly1305/NoPadding", Conscrypt.newProvider())
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(12)))
    cipher.updateAAD(associatedData)
    cipher.doFinal(plaintext)
  }

  def chacha20poly1305WithBouncyCastleLightweight(): Unit = {
    val cipher = new BcChaCha20Poly1305()
    cipher.init(true, new AEADParameters(new KeyParameter(randomBytes(32)), 128, randomBytes(12), associatedData))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def chacha20poly1305WithTinkPredefinedParameters(): Unit = {
    AeadConfig.register()
    val handle = KeysetHandle.generateNew(PredefinedAeadParameters.CHACHA20_POLY1305)
    val aead = handle.getPrimitive(RegistryConfiguration.get(), classOf[Aead])
    aead.encrypt(plaintext, associatedData)
  }

  def chacha20poly1305WithTinkParameters(): Unit = {
    AeadConfig.register()
    val handle = KeysetHandle.generateNew(ChaCha20Poly1305Parameters.create(ChaCha20Poly1305Parameters.Variant.NO_PREFIX))
    val aead = handle.getPrimitive(RegistryConfiguration.get(), classOf[Aead])
    aead.encrypt(plaintext, associatedData)
  }

  def chacha20poly1305WithTinkKeyTemplate(): Unit = {
    AeadConfig.register()
    val handle = KeysetHandle.generateNew(KeyTemplates.get("CHACHA20_POLY1305"))
    val aead = handle.getPrimitive(RegistryConfiguration.get(), classOf[Aead])
    aead.encrypt(plaintext, associatedData)
  }

  def chacha20poly1305WithTinkKeyManagerTemplate(): Unit = {
    AeadConfig.register()
    val handle = KeysetHandle.generateNew(ChaCha20Poly1305KeyManager.chaCha20Poly1305Template())
    val aead = handle.getPrimitive(RegistryConfiguration.get(), classOf[Aead])
    aead.encrypt(plaintext, associatedData)
  }

  def chacha20poly1305WithTinkSubtle(): Unit = {
    val aead = new TinkSubtleChaCha20Poly1305(randomBytes(32))
    aead.encrypt(plaintext, associatedData)
  }

  def chacha20poly1305WithTinkHpke(): Unit = {
    HybridConfig.register()
    val parameters = HpkeParameters.builder()
      .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
      .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
      .setAeadId(HpkeParameters.AeadId.CHACHA20_POLY1305)
      .setVariant(HpkeParameters.Variant.NO_PREFIX)
      .build()
    val privateHandle = KeysetHandle.generateNew(parameters)
    val hybridEncrypt = privateHandle.getPublicKeysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[HybridEncrypt])
    hybridEncrypt.encrypt(plaintext, associatedData)
  }

  def chacha20poly1305WithLazysodium(): Unit = {
    val lazySodium = new LazySodiumJava(new SodiumJava())
    val key = lazySodium.keygen(AEAD.Method.CHACHA20_POLY1305_IETF)
    val nonce = lazySodium.nonce(AEAD.CHACHA20POLY1305_IETF_NPUBBYTES)
    lazySodium.encrypt("hello chacha20-poly1305", "header", nonce, key, AEAD.Method.CHACHA20_POLY1305_IETF)
  }

  def chacha20poly1305WithLazysodiumNative(): Unit = {
    val lazySodium = new LazySodiumJava(new SodiumJava())
    val key = new Array[Byte](AEAD.CHACHA20POLY1305_IETF_KEYBYTES)
    lazySodium.cryptoAeadChaCha20Poly1305IetfKeygen(key)
    val nonce = lazySodium.nonce(AEAD.CHACHA20POLY1305_IETF_NPUBBYTES)
    val ciphertext = new Array[Byte](plaintext.length + AEAD.CHACHA20POLY1305_IETF_ABYTES)
    val ciphertextLength = new Array[Long](1)
    lazySodium.cryptoAeadChaCha20Poly1305IetfEncrypt(
      ciphertext,
      ciphertextLength,
      plaintext,
      plaintext.length.toLong,
      associatedData,
      associatedData.length.toLong,
      null,
      nonce,
      key
    )
  }

  def chacha20poly1305WithTsec(): Unit = {
    val key = ChaCha20Poly1305.defaultKeyGen[IO].generateKey.unsafeRunSync()
    ChaCha20Poly1305
      .encryptWithAAD[IO](PlainText(plaintext), key, ChaCha20Poly1305.defaultIvGen[IO], AAD(associatedData))
      .unsafeRunSync()
  }
}
