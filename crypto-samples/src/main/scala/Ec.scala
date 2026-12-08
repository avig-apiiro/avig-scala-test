package crypto.ec

import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AesGcmParameters
import com.google.crypto.tink.hybrid.EciesParameters
import com.google.crypto.tink.hybrid.EciesPublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.hybrid.PredefinedHybridParameters
import com.google.crypto.tink.subtle.EciesAeadHkdfHybridEncrypt
import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDHEncrypter
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.DefaultBufferedBlockCipher
import org.bouncycastle.crypto.KeyEncoder
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.EthereumIESEngine
import org.bouncycastle.crypto.engines.IESEngine
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.EphemeralKeyPairGenerator
import org.bouncycastle.crypto.generators.KDF2BytesGenerator
import org.bouncycastle.crypto.kems.ECIESKEMGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.modes.SICBlockCipher
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.IESWithCipherParameters
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jce.spec.IESParameterSpec
import org.jose4j.jwe.ContentEncryptionAlgorithmIdentifiers
import org.jose4j.jwe.JsonWebEncryption
import org.jose4j.jwe.KeyManagementAlgorithmIdentifiers
import org.jose4j.jwk.EcJwkGenerator
import org.jose4j.keys.EllipticCurves

object EcSamples {
  private val plaintext: Array[Byte] = "sample plaintext".getBytes(StandardCharsets.UTF_8)
  private val contextInfo: Array[Byte] = "sample context".getBytes(StandardCharsets.UTF_8)

  private val uncompressedPointEncoder: KeyEncoder = new KeyEncoder {
    override def getEncoded(key: AsymmetricKeyParameter): Array[Byte] = {
      key.asInstanceOf[ECPublicKeyParameters].getQ.getEncoded(false)
    }
  }

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def ecWithJcaEcies(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
    keyPairGenerator.initialize(256)
    val keyPair = keyPairGenerator.generateKeyPair()
    val cipher = Cipher.getInstance("ECIES", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.getPublic)
    cipher.doFinal(plaintext)
  }

  def ecWithJcaEciesAesCbc(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
    keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val parameterSpec = new IESParameterSpec(contextInfo, contextInfo, 256, 256, randomBytes(16))
    val cipher = Cipher.getInstance("ECIESwithAES-CBC", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, keyPair.getPublic, parameterSpec)
    cipher.doFinal(plaintext)
  }

  def ecWithBouncyCastleLightweightIesEngine(): Array[Byte] = {
    val domain = new ECDomainParameters(ECNamedCurveTable.getByName("secp256r1"))
    val keyPairGenerator = new ECKeyPairGenerator()
    keyPairGenerator.init(new ECKeyGenerationParameters(domain, new SecureRandom()))
    val recipient = keyPairGenerator.generateKeyPair()
    val engine = new IESEngine(
      new ECDHBasicAgreement(),
      new KDF2BytesGenerator(new SHA256Digest()),
      new HMac(new SHA256Digest()),
      new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(AESEngine.newInstance()))
    )
    val parameters = new ParametersWithIV(new IESWithCipherParameters(contextInfo, contextInfo, 256, 256), randomBytes(16))
    engine.init(recipient.getPublic, parameters, new EphemeralKeyPairGenerator(keyPairGenerator, uncompressedPointEncoder))
    engine.processBlock(plaintext, 0, plaintext.length)
  }

  def ecWithBouncyCastleEthereumIesEngine(): Array[Byte] = {
    val domain = new ECDomainParameters(ECNamedCurveTable.getByName("secp256k1"))
    val keyPairGenerator = new ECKeyPairGenerator()
    keyPairGenerator.init(new ECKeyGenerationParameters(domain, new SecureRandom()))
    val recipient = keyPairGenerator.generateKeyPair()
    val engine = new EthereumIESEngine(
      new ECDHBasicAgreement(),
      new EthereumIESEngine.HandshakeKDFFunction(1, new SHA256Digest()),
      new HMac(new SHA256Digest()),
      new Array[Byte](0),
      new DefaultBufferedBlockCipher(SICBlockCipher.newInstance(AESEngine.newInstance()))
    )
    val parameters = new ParametersWithIV(new IESWithCipherParameters(new Array[Byte](0), new Array[Byte](0), 128, 128), randomBytes(16))
    engine.init(recipient.getPublic, parameters, new EphemeralKeyPairGenerator(keyPairGenerator, uncompressedPointEncoder))
    engine.processBlock(plaintext, 0, plaintext.length)
  }

  def ecWithBouncyCastleEciesKem(): (Array[Byte], Array[Byte]) = {
    val domain = new ECDomainParameters(ECNamedCurveTable.getByName("secp384r1"))
    val keyPairGenerator = new ECKeyPairGenerator()
    keyPairGenerator.init(new ECKeyGenerationParameters(domain, new SecureRandom()))
    val recipient = keyPairGenerator.generateKeyPair()
    val kemGenerator = new ECIESKEMGenerator(32, new KDF2BytesGenerator(new SHA256Digest()), new SecureRandom())
    val secretWithEncapsulation = kemGenerator.generateEncapsulated(recipient.getPublic)
    (secretWithEncapsulation.getSecret, secretWithEncapsulation.getEncapsulation)
  }

  def ecWithGoogleTinkKeyTemplate(): Array[Byte] = {
    HybridConfig.register()
    val privateHandle = KeysetHandle.generateNew(KeyTemplates.get("ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM"))
    val hybridEncrypt = privateHandle.getPublicKeysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[HybridEncrypt])
    hybridEncrypt.encrypt(plaintext, contextInfo)
  }

  def ecWithGoogleTinkPredefinedParameters(): Array[Byte] = {
    HybridConfig.register()
    val privateHandle = KeysetHandle.generateNew(PredefinedHybridParameters.ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM)
    val hybridEncrypt = privateHandle.getPublicKeysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[HybridEncrypt])
    hybridEncrypt.encrypt(plaintext, contextInfo)
  }

  def ecWithGoogleTinkEciesParameters(): Array[Byte] = {
    HybridConfig.register()
    val demParameters = AesGcmParameters.builder()
      .setIvSizeBytes(12)
      .setKeySizeBytes(32)
      .setTagSizeBytes(16)
      .setVariant(AesGcmParameters.Variant.NO_PREFIX)
      .build()
    val eciesParameters = EciesParameters.builder()
      .setCurveType(EciesParameters.CurveType.NIST_P384)
      .setHashType(EciesParameters.HashType.SHA384)
      .setNistCurvePointFormat(EciesParameters.PointFormat.UNCOMPRESSED)
      .setVariant(EciesParameters.Variant.TINK)
      .setDemParameters(demParameters)
      .build()
    val privateHandle = KeysetHandle.generateNew(eciesParameters)
    val hybridEncrypt = privateHandle.getPublicKeysetHandle.getPrimitive(RegistryConfiguration.get(), classOf[HybridEncrypt])
    hybridEncrypt.encrypt(plaintext, contextInfo)
  }

  def ecWithGoogleTinkSubtleEciesHybridEncrypt(): Array[Byte] = {
    HybridConfig.register()
    val privateHandle = KeysetHandle.generateNew(KeyTemplates.get("ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM_RAW"))
    val publicKey = privateHandle.getPublicKeysetHandle.getPrimary.getKey.asInstanceOf[EciesPublicKey]
    val hybridEncrypt = EciesAeadHkdfHybridEncrypt.create(publicKey)
    hybridEncrypt.encrypt(plaintext, contextInfo)
  }

  def ecWithNimbusJoseJweEcdhEs(): String = {
    val recipientKey = new ECKeyGenerator(Curve.P_256).generate()
    val header = new JWEHeader(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM)
    val jweObject = new JWEObject(header, new Payload("sample plaintext"))
    jweObject.encrypt(new ECDHEncrypter(recipientKey.toECPublicKey))
    jweObject.serialize()
  }

  def ecWithNimbusJoseJweHeaderBuilderEcdhEsKeyWrap(): String = {
    val recipientKey = new ECKeyGenerator(Curve.P_384).generate()
    val header = new JWEHeader.Builder(JWEAlgorithm.ECDH_ES_A256KW, EncryptionMethod.A256GCM)
      .keyID(recipientKey.getKeyID)
      .build()
    val jweObject = new JWEObject(header, new Payload("sample plaintext"))
    jweObject.encrypt(new ECDHEncrypter(recipientKey.toECPublicKey))
    jweObject.serialize()
  }

  def ecWithJose4jJweEcdhEs(): String = {
    val recipientKey = EcJwkGenerator.generateJwk(EllipticCurves.P256)
    val jwe = new JsonWebEncryption()
    jwe.setPayload("sample plaintext")
    jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.ECDH_ES_A128KW)
    jwe.setEncryptionMethodHeaderParameter(ContentEncryptionAlgorithmIdentifiers.AES_128_CBC_HMAC_SHA_256)
    jwe.setKey(recipientKey.getPublicKey)
    jwe.getCompactSerialization
  }

  def ecWithJose4jJweEcdhEsLiteral(): String = {
    val recipientKey = EcJwkGenerator.generateJwk(EllipticCurves.P384)
    val jwe = new JsonWebEncryption()
    jwe.setPayload("sample plaintext")
    jwe.setAlgorithmHeaderValue("ECDH-ES")
    jwe.setEncryptionMethodHeaderParameter("A256GCM")
    jwe.setKey(recipientKey.getPublicKey)
    jwe.getCompactSerialization
  }
}
